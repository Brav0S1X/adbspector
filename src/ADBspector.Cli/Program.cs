using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADBspector.Core;
namespace ADBspector.Cli;
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };
    private static void ClearConsole()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Console.Clear();
            }
            else
            {
                Console.Write("\u001b[2J\u001b[3J\u001b[H");
            }
        }
        catch
        {
            Console.Clear();
        }
    }
    private static async Task<int> Main(string[] args)
    {
        CliOptions options;
        try
        {
            options = CliOptions.Parse(args);
        }
        catch (ArgumentException)
        {
            Console.Error.WriteLine("Error: Invalid command-line arguments.");
            PrintUsage();
            return 1;
        }
        if (options.Help)
        {
            PrintUsage();
            return 0;
        }
        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cancellation.Cancel();
        };
        _ = Task.Run(() =>
        {
            try
            {
                while (!cancellation.IsCancellationRequested)
                {
                    if (Console.KeyAvailable)
                    {
                        ConsoleKeyInfo key = Console.ReadKey(intercept: true);

                        if (key.Key == ConsoleKey.Q)
                        {
                            cancellation.Cancel();
                            return;
                        }
                    }

                    Thread.Sleep(100);
                }
            }
            catch
            {
            }
        });
        try
        {
            AllowlistConfiguration allowlist = await LoadJsonAsync<AllowlistConfiguration>(options.AllowlistPath, "allowlist", cancellation.Token)
                ?? new AllowlistConfiguration();
            ThreatIntelConfiguration threatIntel = await LoadJsonAsync<ThreatIntelConfiguration>(options.IocPath, "IOC", cancellation.Token)
                ?? new ThreatIntelConfiguration();
            if (allowlist.SchemaVersion != 1 || threatIntel.SchemaVersion != 1)
                throw new InvalidDataException("Unsupported allowlist/IOC schemaVersion; expected version 1.");
            string extractedToolsDir = AdbToolExtractor.EnsureAdbExtracted();
            ClearConsole();
            var adb = new AdbClient();
            var engine = new HeuristicEngine();
            await adb.CheckAdbAsync(cancellation.Token);
            string serial = await adb.SelectDeviceAsync(options.Serial, cancellation.Token);
            int userId = await adb.GetCurrentUserIdAsync(serial, cancellation.Token);
            DeviceIntegrityContext deviceIntegrity = await adb.GetDeviceIntegrityContextAsync(serial, LogWarning, cancellation.Token);
            IReadOnlyList<string> packages = await adb.GetInstalledPackagesAsync(serial, userId, cancellationToken: cancellation.Token);
            HashSet<string>? accessibility = await adb.GetEnabledAccessibilityPackagesAsync(serial, LogWarning, cancellation.Token);
            HashSet<string>? running = await adb.GetRunningPackagesAsync(serial, packages, LogWarning, cancellation.Token);

            Console.WriteLine($"Device connected. Android user: {userId}. Installed packages: {packages.Count}.");
            var reports = new List<ScanReport>(packages.Count);
            var packageFailures = new Dictionary<string, string>(StringComparer.Ordinal);
            int completed = 0;
            foreach (string package in packages)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                try
                {
                    AppPackageInfo app = await adb.InspectPackageAsync(serial, package, accessibility, running,
                        cancellationToken: cancellation.Token);
                    app.DeviceIntegrity = deviceIntegrity;
                    reports.Add(engine.Analyze(app, allowlist.Entries, threatIntel));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    packageFailures[package] = $"Metadata collection failed ({ex.GetType().Name}): {ex.Message}";
                }

                completed++;
                Console.Write($"\rMetadata scan: {completed}/{packages.Count} packages");
            }
            Console.WriteLine();
            List<ScanReport> deepTargets = reports.ToList();
            for (int i = 0; i < deepTargets.Count; i++)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                ScanReport old = deepTargets[i];
                AppPackageInfo app = old.App!;
                try
                {
                    bool succeeded = await adb.EnrichApkAsync(serial, app, cancellationToken: cancellation.Token);
                    if (!succeeded)
                    {
                        const string issue = "Deep APK collection or static analysis was incomplete.";
                        if (!app.CollectionNotes.Contains(issue, StringComparer.Ordinal))
                            app.CollectionNotes.Add(issue);
                        packageFailures[app.PackageName] = issue;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    app.DeepApkAnalysisSucceeded = false;
                    app.CollectionNotes.Add($"Deep APK analysis failed ({ex.GetType().Name}): {ex.Message}");
                    packageFailures[app.PackageName] = "Deep APK collection or static analysis failed.";
                }
                ScanReport updated = engine.Analyze(app, allowlist.Entries, threatIntel);
                int index = reports.FindIndex(r => r.PackageName == old.PackageName);
                if (index >= 0)
                    reports[index] = updated;
                Console.Write($"\rOffline APK analysis: {i + 1}/{deepTargets.Count} packages");
            }
            if (deepTargets.Count > 0)
                Console.WriteLine();
            List<ScanReport> finalReports = reports
                .Where(IsFinalReportCandidate)
                .OrderByDescending(r => r.RiskScore)
                .ThenBy(r => r.PackageName, StringComparer.Ordinal)
                .ToList();
            var reportByPackage = reports.ToDictionary(r => r.PackageName, StringComparer.Ordinal);
            var includedPackages = finalReports.Select(r => r.PackageName).ToHashSet(StringComparer.Ordinal);
            List<PackageAuditEntry> audit = packages.Select(package =>
            {
                if (!reportByPackage.TryGetValue(package, out ScanReport? report))
                {
                    string failure = packageFailures.GetValueOrDefault(package, "Package metadata was not collected.");
                    return new PackageAuditEntry(package, "CollectionFailed", null, null, "Unknown",
                        new[] { "Package was not analyzed because metadata collection failed." }, "Failed",
                        new[] { failure }, Array.Empty<ApkArtifactAuditEntry>());
                }
                AppPackageInfo app = report.App!;
                string[] exclusionReasons = GetExclusionReasons(report).ToArray();
                string outcome = includedPackages.Contains(package) ? "Included" : "Excluded";
                string collectionStatus = app.CollectionNotes.Count > 0 || app.DeepApkAnalysisSucceeded != true
                    ? "Issues" : "Complete";
                return new PackageAuditEntry(
                    package,
                    outcome,
                    report.RiskScore,
                    report.Level.ToString(),
                    report.IdentityStatus,
                    exclusionReasons,
                    collectionStatus,
                    app.CollectionNotes.ToArray(),
                    app.ApkArtifacts.Select(artifact => new ApkArtifactAuditEntry(
                        artifact.DevicePath, artifact.SizeBytes, artifact.Sha256,
                        artifact.StaticAnalysisSucceeded, artifact.SignatureVerified,
                        artifact.SignerCertificateSha256)).ToArray());
            }).ToList();
            var summary = new ScanSummary(
                PackagesDiscovered: packages.Count,
                PackagesAnalyzed: reports.Count,
                MetadataFailures: audit.Count(item => item.Outcome == "CollectionFailed"),
                DeepAnalysisFailures: reports.Count(r => r.App?.DeepApkAnalysisSucceeded != true),
                PackagesWithCollectionIssues: audit.Count(item => item.CollectionStatus != "Complete"),
                VerifiedSystemImagePackages: reports.Count(r => r.App?.SystemImageIdentityVerified == true),
                LocallyPinnedPackages: reports.Count(r => r.IsAllowlisted),
                BelowThresholdPackages: reports.Count(r => r.RiskScore <= 40),
                ResultsIncluded: finalReports.Count,
                MinimumRiskScoreExclusive: 40);
            for (int i = 5; i > 0; i--)
            {
                cancellation.Token.ThrowIfCancellationRequested();
                Console.Write($"\r[+] Scan completed. Preparing reports in {i} seconds (Press 'q' to quit)...");
                await Task.Delay(1000, cancellation.Token);
            }
            Console.WriteLine();
            ClearConsole();
            await ExportSarifReportAsync(finalReports, summary, options.JsonPath, cancellation.Token);
            await ExportHtmlAsync(finalReports, audit, summary, options.HtmlPath, cancellation.Token);
            try
            {
                string fullHtmlPath = Path.GetFullPath(options.HtmlPath);
                Process.Start(new ProcessStartInfo(fullHtmlPath) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                LogWarning($"Could not launch HTML report automatically: {ex.Message}");
            }
            if (options.Remove)
                await RemoveSelectedAsync(adb, serial, userId, finalReports, cancellation.Token);
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine(new string('=', 65));
            Console.WriteLine("             ADBSPECTOR SECURITY ANALYSIS RESULTS            ");
            Console.WriteLine(new string('=', 65));
            Console.ResetColor();
            Console.WriteLine($"Scan complete: {summary.PackagesAnalyzed}/{summary.PackagesDiscovered} packages analyzed; " +
                $"{summary.VerifiedSystemImagePackages} verified system-image identities; {summary.LocallyPinnedPackages} local signer pins; " +
                $"{summary.BelowThresholdPackages} below threshold; {summary.PackagesWithCollectionIssues} packages with collection issues; " +
                $"{summary.ResultsIncluded} reportable applications (risk > 40, unrecognized identity).");
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("powered by mrkia.ir");
            Console.ResetColor();
            Console.WriteLine();
            Console.WriteLine("Press q to quit.");
            while (true)
            {
                if (Console.KeyAvailable)
                {
                    ConsoleKeyInfo key = Console.ReadKey(intercept: true);
                    if (key.Key == ConsoleKey.Q || key.KeyChar == 'q' || key.KeyChar == 'Q')
                    {
                        Console.WriteLine();
                        Console.WriteLine("[*] Application closing...");
                        for (int seconds = 5; seconds >= 1; seconds--)
                        {
                            Console.Write($"\r[*] Closing safely in {seconds} seconds...");
                            await Task.Delay(1000, CancellationToken.None);
                        }
                        Console.WriteLine();
                        ClearConsole();
                        break;
                    }
                }
                await Task.Delay(200, CancellationToken.None);
            }
            return summary.PackagesWithCollectionIssues == 0 ? 0 : 2;
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine();
            Console.WriteLine("[*] Operation cancelled by user.");
            try
            {
                for (int seconds = 5; seconds >= 1; seconds--)
                {
                    Console.Write($"\r[*] Closing safely in {seconds} seconds...");
                    await Task.Delay(TimeSpan.FromSeconds(1), CancellationToken.None);
                }

                Console.WriteLine();
                ClearConsole();
            }
            catch { }

            return 130;
        }
                catch (Exception ex)
        {
            cancellation.Cancel();

            Console.Error.WriteLine($"\nExecution failed: {ex.Message}");
            Console.Error.WriteLine("Check that ADB is available, the device is connected and authorized, and configuration paths are valid.");

            try
            {
                for (int seconds = 5; seconds >= 1; seconds--)
                {
                    Console.Write($"\r[*] Pausing for {seconds} seconds before exit prompt...");
                    await Task.Delay(TimeSpan.FromSeconds(1), CancellationToken.None);
                }
                Console.WriteLine();
            }
            catch { }

            Console.WriteLine();
            Console.WriteLine("Press q to quit.");
            
            while (true)
            {
                if (Console.KeyAvailable)
                {
                    ConsoleKeyInfo key = Console.ReadKey(intercept: true);
                    if (key.Key == ConsoleKey.Q || key.KeyChar == 'q' || key.KeyChar == 'Q')
                    {
                        Console.WriteLine();
                        Console.WriteLine("[*] Application exiting...");
                        break;
                    }
                }
                await Task.Delay(200, CancellationToken.None);
            }

            return 1;
        }
    }
    private static bool IsFinalReportCandidate(ScanReport report) => GetExclusionReasons(report).Count == 0;
    private static List<string> GetExclusionReasons(ScanReport report)
    {
        var reasons = new List<string>();
        if (report.RiskScore <= 40)
            reasons.Add($"Risk score {report.RiskScore}/100 did not exceed the required threshold of 40.");
        if (report.App?.SystemImageIdentityVerified == true)
            reasons.Add("Excluded because the package identity is tied to a verified system image.");
        if (report.IsAllowlisted)
            reasons.Add("Excluded because an exact locally configured package + signer pin matched.");
        return reasons;
    }
    private static async Task RemoveSelectedAsync(AdbClient adb, string serial, int userId,
        IReadOnlyList<ScanReport> reports, CancellationToken cancellationToken)
    {
        ScanReport[] candidates = reports
            .Where(r => !r.IsAllowlisted && r.App?.SystemClassificationKnown == true && !r.IsSystemApp)
            .ToArray();
        if (candidates.Length == 0)
        {
            Console.WriteLine("No reportable, confidently classified non-system applications are eligible for removal.");
            return;
        }
        Console.WriteLine("Selective removal is limited to reportable non-system applications for the active Android user.");
        for (int i = 0; i < candidates.Length; i++)
            Console.WriteLine($"{i + 1}. {candidates[i].PackageName} - risk {candidates[i].RiskScore}/100 ({candidates[i].Level})");
        Console.Write("Enter the item numbers separated by commas, or press Enter to cancel: ");
        string? input = Console.ReadLine();
        int[] selected;
        try
        {
            selected = (input ?? string.Empty)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(value => int.Parse(value, System.Globalization.CultureInfo.InvariantCulture))
                .Distinct()
                .ToArray();
        }
        catch (FormatException)
        {
            Console.WriteLine("Invalid selection; no applications were removed.");
            return;
        }
        if (selected.Length == 0)
        {
            Console.WriteLine("Removal cancelled.");
            return;
        }
        if (selected.Any(index => index < 1 || index > candidates.Length))
        {
            Console.WriteLine("Selection is out of range; no applications were removed.");
            return;
        }
        Console.Write($"Type REMOVE to confirm removal for Android user {userId}: ");
        if (!string.Equals(Console.ReadLine(), "REMOVE", StringComparison.Ordinal))
        {
            Console.WriteLine("Confirmation did not match; no applications were removed.");
            return;
        }
        foreach (int index in selected)
        {
            string packageName = candidates[index - 1].PackageName;
            try
            {
                string result = await adb.UninstallForCurrentUserAsync(serial, userId, packageName, cancellationToken);
                Console.WriteLine($"{packageName}: removal command completed.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Console.Error.WriteLine($"{packageName}: removal failed.");
            }
        }
    }
    private static async Task<T?> LoadJsonAsync<T>(string path, string kind, CancellationToken cancellationToken) where T : class
    {
        if (!File.Exists(path))
            return null;

        await using FileStream stream = File.OpenRead(path);
        try
        {
            return await JsonSerializer.DeserializeAsync<T>(stream, JsonOptions, cancellationToken);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid {kind} JSON; check the file format and schemaVersion.", ex);
        }
    }
    private static async Task ExportSarifReportAsync(IReadOnlyCollection<ScanReport> reports, ScanSummary summary, string path, CancellationToken cancellationToken)
    {
        var rulesDict = new Dictionary<string, object>();
        var sarifResults = new List<object>();
        foreach (var report in reports)
        {
            foreach (var finding in report.Findings)
            {
                if (!rulesDict.ContainsKey(finding.Id))
                {
                    rulesDict[finding.Id] = new
                    {
                        id = finding.Id,
                        name = finding.Category,
                        shortDescription = new { text = finding.Category },
                        fullDescription = new { text = finding.Evidence }
                    };
                }
                sarifResults.Add(new
                {
                    ruleId = finding.Id,
                    level = finding.Severity is ThreatLevel.Critical or ThreatLevel.High ? "error" :
                            finding.Severity is ThreatLevel.Medium ? "warning" : "note",
                    message = new { text = finding.Evidence },
                    locations = new[]
                    {
                        new
                        {
                            physicalLocation = new
                            {
                                artifactLocation = new { uri = report.PackageName }
                            }
                        }
                    },
                    properties = new
                    {
                        packageName = report.PackageName,
                        riskScore = report.RiskScore,
                        points = finding.Points,
                        author = "mrkia.ir"
                    }
                });
            }
        }
        var sarifDocument = new
        {
            version = "2.1.0",
            schema = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
            runs = new[]
            {
                new
                {
                    tool = new
                    {
                        driver = new
                        {
                            name = "ADBspector Enterprise",
                            version = "1.0.0",
                            informationUri = "https://mrkia.ir",
                            rules = rulesDict.Values.ToArray()
                        }
                    },
                    invocations = new[]
                    {
                        new { executionSuccessful = true, endTimeUtc = DateTimeOffset.UtcNow }
                    },
                    results = sarifResults.ToArray()
                }
            }
        };
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(sarifDocument, JsonOptions), cancellationToken);
    }
    private static async Task ExportHtmlAsync(IReadOnlyCollection<ScanReport> reports,
        IReadOnlyCollection<PackageAuditEntry> audit, ScanSummary summary, string path, CancellationToken cancellationToken)
    {
        static string E(string? value) => System.Net.WebUtility.HtmlEncode(value ?? string.Empty);
        var html = new System.Text.StringBuilder("""
            <!doctype html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <title>ADBspector Enterprise - Android Security Scan</title>
            <style>
            body{font:15px system-ui,sans-serif;margin:2rem;background:#101827;color:#e5edf8}
            h1{color:#7dd3fc}p{line-height:1.5}.summary{display:flex;flex-wrap:wrap;gap:.75rem;margin:1.25rem 0}
            .card{background:#1d2a3d;border:1px solid #40516b;border-radius:.5rem;padding:.8rem 1rem}
            table{border-collapse:collapse;width:100%}td,th{border:1px solid #40516b;padding:.6rem;text-align:left;vertical-align:top}
            th{background:#26354a;position:sticky;top:0}.Critical,.High{color:#ff7878}.Medium{color:#facc15}.Low{color:#b8c4d6}
            code{overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0}
            .footer{margin-top:2rem;text-align:center;color:#38bdf8;font-weight:bold}
            </style>
            </head>
            <body>
            <h1>ADBspector Enterprise - Android Security Scan</h1>
            <p>The results table includes only applications scoring above 40/100 without an accepted signer identity. The expandable package audit lists every discovered package, including exclusions and collection issues. Scores are review aids, not proof of malware.</p>
            <div class="summary">
            """);
        html.Append("<div class=\"card\"><b>Packages analyzed</b><br>").Append(summary.PackagesAnalyzed).Append(" / ").Append(summary.PackagesDiscovered).Append("</div>")
            .Append("<div class=\"card\"><b>Metadata failures</b><br>").Append(summary.MetadataFailures).Append("</div>")
            .Append("<div class=\"card\"><b>Deep-analysis failures</b><br>").Append(summary.DeepAnalysisFailures).Append("</div>")
            .Append("<div class=\"card\"><b>Verified system-image identities excluded</b><br>").Append(summary.VerifiedSystemImagePackages).Append("</div>")
            .Append("<div class=\"card\"><b>Local signer pins matched</b><br>").Append(summary.LocallyPinnedPackages).Append("</div>")
            .Append("<div class=\"card\"><b>Packages with collection issues</b><br>").Append(summary.PackagesWithCollectionIssues).Append("</div>")
            .Append("<div class=\"card\"><b>Below risk threshold</b><br>").Append(summary.BelowThresholdPackages).Append("</div>")
            .Append("<div class=\"card\"><b>Applications listed</b><br>").Append(summary.ResultsIncluded).Append("</div>")
            .Append("</div><table><thead><tr><th>Application / package</th><th>Version</th><th>Identity</th><th>Risk</th><th>Findings and evidence</th><th>APK SHA-256</th><th>Signer SHA-256</th><th>Installer</th></tr></thead><tbody>");
        if (reports.Count == 0)
        {
            html.Append("<tr><td colspan=\"8\">No applications met the reporting criteria.</td></tr>");
        }
        else
        {
            foreach (ScanReport report in reports)
            {
                FinalReportEntry entry = ToFinalReportEntry(report);
                string evidence = string.Join("\n", entry.Findings.Select(f => $"[{f.Severity}] {f.Evidence}")
                    .Concat(entry.CollectionNotes.Select(note => $"[Collection] {note}")));
                html.Append("<tr><td><b>").Append(E(entry.ApplicationName)).Append("</b><br><code>").Append(E(entry.PackageName)).Append("</code></td><td>")
                    .Append(E(entry.Version)).Append("</td><td><b>").Append(E(entry.IdentityStatus)).Append("</b><br>").Append(E(entry.IdentityEvidence))
                    .Append("</td><td class=\"").Append(E(entry.RiskLevel)).Append("\">").Append(entry.RiskScore).Append("/100 - ").Append(E(entry.RiskLevel))
                    .Append("</td><td><pre>").Append(E(evidence)).Append("</pre></td><td><code>").Append(E(entry.ApkSha256))
                    .Append("</code></td><td><code>").Append(E(entry.SignerCertificateSha256)).Append("</code></td><td><code>")
                    .Append(E(entry.InstallerPackageName)).Append("</code></td></tr>");
            }
        }
        html.Append("</tbody></table>");
        html.Append("<details><summary>Package outcome audit (all ").Append(audit.Count).Append(" discovered packages)</summary>")
            .Append("<table><thead><tr><th>Package</th><th>Outcome</th><th>Risk</th><th>Identity</th><th>Reason / collection details</th><th>APK artifacts</th></tr></thead><tbody>");
        foreach (PackageAuditEntry item in audit)
        {
            string reasons = string.Join("\n", item.Reasons.Concat(item.CollectionNotes.Select(note => "[Collection] " + note)));
            string artifacts = string.Join("\n", item.ApkArtifacts.Select(artifact =>
                $"{artifact.DevicePath} | {artifact.SizeBytes?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "size unavailable"} bytes | SHA-256 {artifact.Sha256 ?? "unavailable"} | static {artifact.StaticAnalysisSucceeded?.ToString() ?? "unknown"} | signature {artifact.SignatureVerified?.ToString() ?? "unknown"} | signer SHA-256 {artifact.SignerCertificateSha256 ?? "unavailable"}"));
            html.Append("<tr><td><code>").Append(E(item.PackageName)).Append("</code></td><td>").Append(E(item.Outcome))
                .Append(" (collection: ").Append(E(item.CollectionStatus)).Append(")</td><td>")
                .Append(item.RiskScore?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "N/A")
                .Append(item.RiskLevel is null ? string.Empty : "/100 - " + E(item.RiskLevel))
                .Append("</td><td>").Append(E(item.IdentityStatus)).Append("</td><td><pre>").Append(E(reasons))
                .Append("</pre></td><td><pre>").Append(E(artifacts)).Append("</pre></td></tr>");
        }
        html.Append("</tbody></table></details>");
        html.Append("<div class=\"footer\">powered by mrkia.ir</div>");
        html.Append("</body></html>");
        await File.WriteAllTextAsync(path, html.ToString(), cancellationToken);
    }
    private static FinalReportEntry ToFinalReportEntry(ScanReport report)
    {
        AppPackageInfo? app = report.App;
        string packageName = EnglishOr(report.PackageName, "unknown.package");
        string appName = EnglishOr(app?.AppLabel, packageName);
        return new FinalReportEntry(
            ApplicationName: appName,
            PackageName: packageName,
            Version: EnglishOr(app?.VersionName, "Unknown"),
            RiskScore: report.RiskScore,
            RiskLevel: report.Level.ToString(),
            IdentityStatus: report.IdentityStatus,
            IdentityEvidence: GetEnglishIdentityEvidence(report.IdentityStatus),
            ApkSha256: EnglishOr(app?.ApkSha256, ""),
            SignerCertificateSha256: EnglishOr(app?.SignerCertificateSha256, ""),
            InstallerPackageName: EnglishOr(app?.InstallerPackageName, ""),
            Findings: report.Findings.Select(f => new FindingEntry(
                f.Id,
                f.Category,
                f.Severity.ToString(),
                f.Points,
                f.Id.StartsWith("ioc-", StringComparison.Ordinal)
                    ? "The APK hash or package ID matched a locally configured indicator. Validate the indicator source before remediation."
                    : EnglishOr(f.Evidence, "Evidence omitted because the source text is not English."))).ToArray(),
            CollectionNotes: app?.CollectionNotes.ToArray() ?? Array.Empty<string>());
    }
    private static string GetEnglishIdentityEvidence(string status) => status switch
    {
        "VerifiedSystemImage" => "The package is tied to this device's verified system image.",
        "SystemPackageUnverified" => "Android classifies this as a system package, but verified identity evidence is incomplete.",
        "SignerObservedNotAttributed" => "The APK signature was verified, but no trusted publisher attribution is configured.",
        "SignerMismatch" => "The observed APK signer does not match the locally pinned signer for this package.",
        _ => "No accepted signer or verified system-image identity was established."
    };
    private static string EnglishOr(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;
        string text = value.Trim();
        bool printableAscii = text.All(character => character is '\r' or '\n' or '\t' || character is >= ' ' and <= '~');
        return printableAscii ? text : fallback;
    }
    private static void LogWarning(string message) => Console.Error.WriteLine("Warning: Optional Android metadata could not be collected.");
    private static void PrintUsage()
    {
        Console.WriteLine("""
            ADBspector Enterprise CLI
            Usage: dotnet run --project ADBspector.Cli/ADBspector.Cli.csproj -- [options]
              --serial <id>       Select an ADB device when multiple devices are connected
              --allowlist <file>  Exact package + signer SHA-256 pins (default: allowlist.json)
              --ioc <file>        Local IOC database (default: ioc.json)
              --json <file>       SARIF report path (default: report.json)
              --html <file>       HTML report path (default: report.html)
              --remove            Offer selective removal with item selection and exact REMOVE confirmation
              --help              Show this help
            Every scan writes both SARIF and HTML reports.
            """);
    }
    private sealed record ScanSummary(
        int PackagesDiscovered,
        int PackagesAnalyzed,
        int MetadataFailures,
        int DeepAnalysisFailures,
        int PackagesWithCollectionIssues,
        int VerifiedSystemImagePackages,
        int LocallyPinnedPackages,
        int BelowThresholdPackages,
        int ResultsIncluded,
        int MinimumRiskScoreExclusive);
    private sealed record PackageAuditEntry(
        string PackageName,
        string Outcome,
        int? RiskScore,
        string? RiskLevel,
        string IdentityStatus,
        IReadOnlyList<string> Reasons,
        string CollectionStatus,
        IReadOnlyList<string> CollectionNotes,
        IReadOnlyList<ApkArtifactAuditEntry> ApkArtifacts);
    private sealed record ApkArtifactAuditEntry(
        string DevicePath,
        long? SizeBytes,
        string? Sha256,
        bool? StaticAnalysisSucceeded,
        bool? SignatureVerified,
        string? SignerCertificateSha256);
    private sealed record FindingEntry(
        string Id,
        string Category,
        string Severity,
        int Points,
        string Evidence);
    private sealed record FinalReportEntry(
        string ApplicationName,
        string PackageName,
        string Version,
        int RiskScore,
        string RiskLevel,
        string IdentityStatus,
        string IdentityEvidence,
        string ApkSha256,
        string SignerCertificateSha256,
        string InstallerPackageName,
        IReadOnlyList<FindingEntry> Findings,
        IReadOnlyList<string> CollectionNotes);
    private sealed class CliOptions
    {
        public string? Serial { get; private set; }
        public bool Remove { get; private set; }
        public bool Help { get; private set; }
        public string AllowlistPath { get; private set; } = "allowlist.json";
        public string IocPath { get; private set; } = "ioc.json";
        public string JsonPath { get; private set; } = "report.json";
        public string HtmlPath { get; private set; } = "report.html";
        public static CliOptions Parse(string[] args)
        {
            var result = new CliOptions();
            for (int i = 0; i < args.Length; i++)
            {
                string Value(string option)
                {
                    if (++i >= args.Length || args[i].StartsWith("--", StringComparison.Ordinal))
                        throw new ArgumentException($"Option {option} requires a value.");
                    return args[i];
                }
                switch (args[i])
                {
                    case "--serial": result.Serial = Value("--serial"); break;
                    case "--allowlist": result.AllowlistPath = Value("--allowlist"); break;
                    case "--ioc": result.IocPath = Value("--ioc"); break;
                    case "--json": result.JsonPath = Value("--json"); break;
                    case "--html": result.HtmlPath = Value("--html"); break;
                    case "--remove": result.Remove = true; break;
                    case "--help":
                    case "-h": result.Help = true; break;
                    default: throw new ArgumentException("Unknown command-line option.");
                }
            }
            return result;
        }
    }
}
