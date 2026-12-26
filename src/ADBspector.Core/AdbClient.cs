using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Reflection;
namespace ADBspector.Core;


public static class AdbToolExtractor
{
    public static string EnsureAdbExtracted()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "ADBspector", "tools");
        Directory.CreateDirectory(tempDir);

        string adbPath = Path.Combine(tempDir, "adb.exe");
        string apiPath = Path.Combine(tempDir, "AdbWinApi.dll");
        string usbPath = Path.Combine(tempDir, "AdbWinUsbApi.dll");

        ExtractResource("ADBspector.Cli.tools.adb.exe", adbPath);
        ExtractResource("ADBspector.Cli.tools.AdbWinApi.dll", apiPath);
        ExtractResource("ADBspector.Cli.tools.AdbWinUsbApi.dll", usbPath);

        return tempDir;
    }

    private static void ExtractResource(string resourceName, string outputPath)
    {
        if (File.Exists(outputPath)) return;
        
        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream == null) return;

        using var fileStream = new FileStream(outputPath, FileMode.Create, FileAccess.Write);
        stream.CopyTo(fileStream);
    }
}

public sealed class AdbClient
{
    private static readonly Regex PackagePattern = new(@"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$", RegexOptions.Compiled);
    private static readonly Regex PermissionPattern = new(@"^[A-Za-z0-9_.]+permission\.[A-Za-z0-9_.]+$", RegexOptions.Compiled);
    private readonly string _adbExecutable;
    private readonly string _apksignerExecutable;
    private readonly string _aaptExecutable;

    public AdbClient(string adbExecutable = "adb", string apksignerExecutable = "apksigner", string aaptExecutable = "aapt")
    {
        _adbExecutable = ResolveSdkTool(adbExecutable, "platform-tools");
        _apksignerExecutable = ResolveSdkTool(apksignerExecutable, "build-tools");
        _aaptExecutable = ResolveSdkTool(aaptExecutable, "build-tools");
    }

    private static string ResolveSdkTool(string executable, string sdkFolder)
    {
        if (Path.IsPathRooted(executable) || executable.Contains(Path.DirectorySeparatorChar) ||
            executable.Contains(Path.AltDirectorySeparatorChar)) return executable;

        string[] fileNames = OperatingSystem.IsWindows() && string.IsNullOrEmpty(Path.GetExtension(executable))
            ? [executable + ".exe", executable + ".bat", executable + ".cmd"]
            : [executable];
        string bundledTools = Path.Combine(AppContext.BaseDirectory, "tools");
        string bundledToolDirectory = Path.Combine(bundledTools, sdkFolder);
        if (Directory.Exists(bundledToolDirectory))
        {
            IEnumerable<string> bundledVersions = sdkFolder == "build-tools"
                ? Directory.EnumerateDirectories(bundledToolDirectory)
                    .OrderBy(path => Path.GetFileName(path)!.Contains('-'))
                    .ThenByDescending(Path.GetFileName, StringComparer.Ordinal)
                : [bundledToolDirectory];
            foreach (string version in bundledVersions)
            {
                foreach (string fileName in fileNames)
                {
                    string candidate = Path.Combine(version, fileName);
                    if (File.Exists(candidate)) return candidate;
                }
            }
        }

        var sdkRoots = new[]
        {
            Environment.GetEnvironmentVariable("ANDROID_SDK_ROOT"),
            Environment.GetEnvironmentVariable("ANDROID_HOME"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Android", "Sdk"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Android", "Sdk"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Library", "Android", "sdk")
        }.OfType<string>().Where(root => !string.IsNullOrWhiteSpace(root)).Distinct(StringComparer.OrdinalIgnoreCase);

        foreach (string root in sdkRoots)
        {
            string toolDirectory = Path.Combine(root!, sdkFolder);
            if (!Directory.Exists(toolDirectory)) continue;
            IEnumerable<string> versions = sdkFolder == "build-tools"
                ? Directory.EnumerateDirectories(toolDirectory)
                    .OrderBy(path => Path.GetFileName(path)!.Contains('-'))
                    .ThenByDescending(Path.GetFileName, StringComparer.Ordinal)
                : [toolDirectory];
            foreach (string version in versions)
            {
                foreach (string fileName in fileNames)
                {
                    string candidate = Path.Combine(version, fileName);
                    if (File.Exists(candidate)) return candidate;
                }
            }
        }
        return executable;
    }

    public async Task CheckAdbAsync(CancellationToken cancellationToken = default)
    {
        _ = await RunAsync(_adbExecutable, ["version"], TimeSpan.FromSeconds(15), cancellationToken);
    }

    public async Task<string> SelectDeviceAsync(string? requestedSerial = null, CancellationToken cancellationToken = default)
    {
        var result = await RunAsync(_adbExecutable, ["devices"], TimeSpan.FromSeconds(20), cancellationToken);
        var devices = result.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => Regex.Match(line.Trim(), @"^(\S+)\s+(\S+)"))
            .Where(match => match.Success && match.Groups[2].Value == "device")
            .Select(match => match.Groups[1].Value)
            .ToList();

        if (!string.IsNullOrWhiteSpace(requestedSerial))
        {
            if (!devices.Contains(requestedSerial, StringComparer.Ordinal))
                throw new InvalidOperationException($"Device '{requestedSerial}' is not connected and ADB-authorized.");
            return requestedSerial;
        }

        if (devices.Count == 0)
            throw new InvalidOperationException("هیچ دستگاه متصل و مجازی از طریق ADB یافت نشد. لطفاً USB Debugging را فعال کنید.");

        var targets = new List<(string Serial, string Name)>();
        foreach (var dev in devices)
        {
            string brand = "";
            string model = "";
            try
            {
                var bRes = await AdbAsync(dev, TimeSpan.FromSeconds(5), cancellationToken, "shell", "getprop", "ro.product.brand");
                brand = bRes.Trim();
            }
            catch { }

            try
            {
                var mRes = await AdbAsync(dev, TimeSpan.FromSeconds(5), cancellationToken, "shell", "getprop", "ro.product.model");
                model = mRes.Trim();
            }
            catch { }

            string displayName = $"{brand} {model}".Trim();
            if (string.IsNullOrWhiteSpace(displayName))
                displayName = "Android Device";

            targets.Add((dev, displayName));
        }

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("\n=======================================================");
        Console.WriteLine("           ADBSPECTOR - CONNECTED TARGET DEVICES          ");
        Console.WriteLine("=======================================================");
        Console.ResetColor();

        for (int i = 0; i < targets.Count; i++)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write($"[{i + 1}] ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write($"{targets[i].Name}");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine($" ({targets[i].Serial})");
            Console.ResetColor();
        }

        if (targets.Count == 1)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"\n[*] Auto-selected target: {targets[0].Name} ({targets[0].Serial})\n");
            Console.ResetColor();
            return targets[0].Serial;
        }

        while (true)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write("\n[*] Enter target >_ ");
            Console.ResetColor();

            string? input = Console.ReadLine()?.Trim();
            if (int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int idx) && idx >= 1 && idx <= targets.Count)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"[+] Target confirmed: {targets[idx - 1].Name}\n");
                Console.ResetColor();
                return targets[idx - 1].Serial;
            }

            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[!] انتخاب نامعتبر است. لطفاً عدد شماره دستگاه را وارد کنید.");
            Console.ResetColor();
        }
    }

    public async Task<IReadOnlyList<string>> GetInstalledPackagesAsync(string serial, int userId, bool thirdPartyOnly = false, CancellationToken cancellationToken = default)
    {
        var command = new List<string> { "shell", "pm", "list", "packages" };
        if (thirdPartyOnly) command.Add("-3");
        command.AddRange(["--user", userId.ToString(CultureInfo.InvariantCulture)]);
        var output = await AdbAsync(serial, TimeSpan.FromSeconds(30), cancellationToken, command.ToArray());

        var packages = output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim())
            .Where(line => line.StartsWith("package:", StringComparison.Ordinal))
            .Select(line => line["package:".Length..].Trim().Split('=', 2).Last().Split(' ', 2)[0])
            .Distinct(StringComparer.Ordinal)
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToList();

        string[] invalidPackages = packages.Where(name => !PackagePattern.IsMatch(name)).ToArray();
        if (invalidPackages.Length > 0)
            throw new InvalidDataException($"ADB returned package name(s) outside the accepted package-id format: {string.Join(", ", invalidPackages.Take(5))}");
        return packages;
    }

    public async Task<int> GetCurrentUserIdAsync(string serial, CancellationToken cancellationToken = default)
    {
        string output = await AdbAsync(serial, TimeSpan.FromSeconds(15), cancellationToken, "shell", "am", "get-current-user");
        if (!int.TryParse(output.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int userId) || userId < 0)
            throw new InvalidDataException("Could not determine the active Android user; refusing user-scoped changes.");
        return userId;
    }

    public async Task<DeviceIntegrityContext> GetDeviceIntegrityContextAsync(
        string serial, Action<string>? log = null, CancellationToken cancellationToken = default)
    {
        async Task<string?> ReadProperty(string property)
        {
            try
            {
                string value = (await AdbAsync(serial, TimeSpan.FromSeconds(10), cancellationToken,
                    "shell", "getprop", property)).Trim();
                return value.Length == 0 ? null : value;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log?.Invoke($"[WARNING] Android integrity property '{property}' unavailable: {ex.Message}");
                return null;
            }
        }

        string? bootState = await ReadProperty("ro.boot.verifiedbootstate");
        string? lockedValue = await ReadProperty("ro.boot.flash.locked");
        string? vbmetaState = await ReadProperty("ro.boot.vbmeta.device_state");
        bool? bootloaderLocked = lockedValue switch
        {
            "1" => true,
            "0" => false,
            _ when string.Equals(vbmetaState, "locked", StringComparison.OrdinalIgnoreCase) => true,
            _ when string.Equals(vbmetaState, "unlocked", StringComparison.OrdinalIgnoreCase) => false,
            _ => null
        };

        return new DeviceIntegrityContext
        {
            VerifiedBootState = bootState,
            BootloaderLocked = bootloaderLocked,
            VbmetaDeviceState = vbmetaState
        };
    }

    public async Task<HashSet<string>?> GetEnabledAccessibilityPackagesAsync(
        string serial, Action<string>? log = null, CancellationToken cancellationToken = default)
    {
        try
        {
            string value = (await AdbAsync(serial, TimeSpan.FromSeconds(15), cancellationToken,
                "shell", "settings", "get", "secure", "enabled_accessibility_services")).Trim();
            if (value.Equals("null", StringComparison.OrdinalIgnoreCase)) value = string.Empty;
            return value.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(component => component.Split('/', 2)[0])
                .Where(component => component.Length > 0)
                .ToHashSet(StringComparer.Ordinal);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.Invoke($"[WARNING] Accessibility state unavailable: {ex.Message}");
            return null;
        }
    }

    public async Task<HashSet<string>?> GetRunningPackagesAsync(
        string serial, IReadOnlyCollection<string> installedPackages, Action<string>? log = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            string output = await AdbAsync(serial, TimeSpan.FromSeconds(20), cancellationToken, "shell", "ps", "-A");
            var known = installedPackages.ToHashSet(StringComparer.Ordinal);
            var running = new HashSet<string>(StringComparer.Ordinal);
            foreach (string line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length == 0) continue;
                string processName = fields[^1].Trim().Trim('(', ')');
                string baseName = processName.Split(':', 2)[0];
                if (known.Contains(baseName)) running.Add(baseName);
            }
            return running;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.Invoke($"[WARNING] Live process snapshot unavailable: {ex.Message}");
            return null;
        }
    }

    public async Task<AppPackageInfo> InspectPackageAsync(
        string serial,
        string packageName,
        IReadOnlySet<string>? enabledAccessibility,
        IReadOnlySet<string>? runningPackages,
        Action<string>? log = null,
        CancellationToken cancellationToken = default)
    {
        ValidatePackageName(packageName);
        log?.Invoke($"[METADATA] {packageName}");
        string dump = await AdbAsync(serial, TimeSpan.FromSeconds(30), cancellationToken, "shell", "dumpsys", "package", packageName);
        var app = new AppPackageInfo { PackageName = packageName };

        ParseMetadata(dump, app);
        ParsePermissions(dump, app);
        app.HasBootCompletedReceiver = dump.Contains("android.intent.action.BOOT_COMPLETED", StringComparison.Ordinal);
        app.AccessibilityEnabled = enabledAccessibility?.Any(component =>
            component.Equals(packageName, StringComparison.Ordinal) || component.StartsWith(packageName + "/", StringComparison.Ordinal));
        app.IsProcessRunning = runningPackages?.Contains(packageName);

        try
        {
            string paths = await AdbAsync(serial, TimeSpan.FromSeconds(15), cancellationToken, "shell", "pm", "path", packageName);
            foreach (string line in paths.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string path = line.Trim();
                if (path.StartsWith("package:", StringComparison.Ordinal)) app.ApkPaths.Add(path["package:".Length..].Trim());
            }
            app.ApkPath = app.ApkPaths.FirstOrDefault(path => path.EndsWith("/base.apk", StringComparison.Ordinal))
                          ?? app.ApkPaths.FirstOrDefault() ?? "unknown";
            if (app.ApkPaths.Count == 0) app.CollectionNotes.Add("APK path was not returned by pm path.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            app.CollectionNotes.Add($"APK path unavailable: {ex.Message}");
        }

        try
        {
            string output = await AdbAsync(serial, TimeSpan.FromSeconds(10), cancellationToken,
                "shell", "cmd", "appops", "get", packageName, "SYSTEM_ALERT_WINDOW");
            Match match = Regex.Match(output, @"SYSTEM_ALERT_WINDOW\s*:\s*(allow|foreground|ignore|deny|default)\b", RegexOptions.IgnoreCase);
            if (match.Success)
                app.OverlayAllowed = match.Groups[1].Value.Equals("allow", StringComparison.OrdinalIgnoreCase)
                                     || match.Groups[1].Value.Equals("foreground", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            app.CollectionNotes.Add($"Overlay AppOp unavailable: {ex.Message}");
        }

        try
        {
            string result = await AdbAsync(serial, TimeSpan.FromSeconds(15), cancellationToken,
                "shell", "cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN",
                "-c", "android.intent.category.LAUNCHER", packageName);
            app.HasLauncherActivity = !result.Contains("No activity found", StringComparison.OrdinalIgnoreCase)
                                     && result.Contains(packageName, StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            app.CollectionNotes.Add($"Launcher activity resolution unavailable: {ex.Message}");
        }

        return app;
    }

    public async Task<bool> EnrichApkAsync(
        string serial, AppPackageInfo app, Action<string>? log = null, CancellationToken cancellationToken = default)
    {
        if (app.ApkPaths.Count == 0 || app.ApkPath == "unknown")
        {
            app.DeepApkAnalysisSucceeded = false;
            app.StaticAnalysisSucceeded = false;
            app.CollectionNotes.Add("Deep APK analysis skipped: no readable APK path.");
            return false;
        }

        string[] paths = app.ApkPaths.Distinct(StringComparer.Ordinal)
            .OrderBy(path => path.Equals(app.ApkPath, StringComparison.Ordinal) ? 0 : 1)
            .ToArray();
        app.ApkArtifacts.Clear();
        app.StaticAnalysisSignals.Clear();
        app.ObservedDomains.Clear();
        app.DexFilesAnalyzed = 0;
        app.NativeLibrariesAnalyzed = 0;
        app.RequestedPermissions.AddRange([]);
        bool allCollected = true;
        bool allStaticSucceeded = true;
        bool baseSignatureProcessed = false;
        var signerDigests = new HashSet<string>(StringComparer.Ordinal);
        long totalApkSize = 0;

        foreach (string remotePath in paths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string temporaryPath = Path.Combine(Path.GetTempPath(), $"adbspector-{Guid.NewGuid():N}.apk");
            var artifact = new ApkArtifactInfo { DevicePath = remotePath };
            app.ApkArtifacts.Add(artifact);
            bool temporaryFileDeleted = true;
            try
            {
                log?.Invoke($"[DEEP] Inspecting APK split for {app.PackageName} (temporary; deleted after inspection)");
                var pull = await RunAsync(_adbExecutable, ["-s", serial, "pull", remotePath, temporaryPath],
                    TimeSpan.FromMinutes(2), cancellationToken);
                EnsureSuccess(pull, _adbExecutable);
                var apkFile = new FileInfo(temporaryPath);
                artifact.SizeBytes = apkFile.Length;
                totalApkSize = checked(totalApkSize + apkFile.Length);
                await using (var hashStream = File.OpenRead(temporaryPath))
                    artifact.Sha256 = Convert.ToHexString(await SHA256.HashDataAsync(hashStream, cancellationToken));
                if (remotePath.Equals(app.ApkPath, StringComparison.Ordinal))
                {
                    app.ApkSizeBytes = apkFile.Length;
                    app.ApkSha256 = artifact.Sha256;
                }

                try
                {
                    await using var analysisStream = File.OpenRead(temporaryPath);
                    ApkStaticAnalyzer.Result staticResult = ApkStaticAnalyzer.Analyze(analysisStream);
                    artifact.StaticAnalysisSucceeded = staticResult.Succeeded;
                    allStaticSucceeded &= staticResult.Succeeded;
                    foreach (string note in staticResult.Notes)
                        app.CollectionNotes.Add($"{remotePath}: {note}");
                    if (remotePath.Equals(app.ApkPath, StringComparison.Ordinal))
                    {
                        app.ManifestPackageName = staticResult.ManifestPackageName;
                        app.TargetSdkVersion ??= staticResult.TargetSdkVersion;
                        app.IsDebuggable = staticResult.IsDebuggable;
                        app.UsesCleartextTraffic = staticResult.UsesCleartextTraffic;
                        app.ExportedComponentCount = staticResult.ExportedComponentCount;
                        app.UnprotectedExportedComponentCount = staticResult.UnprotectedExportedComponentCount;
                    }
                    else if (!string.IsNullOrWhiteSpace(staticResult.ManifestPackageName) &&
                             !staticResult.ManifestPackageName.Equals(app.PackageName, StringComparison.Ordinal))
                    {
                        allStaticSucceeded = false;
                        app.CollectionNotes.Add($"{remotePath}: split manifest package does not match the installed package ID.");
                    }
                    foreach (string permission in staticResult.RequestedPermissions)
                        if (!app.RequestedPermissions.Contains(permission, StringComparer.Ordinal))
                            app.RequestedPermissions.Add(permission);
                    foreach (StaticAnalysisSignal signal in staticResult.Signals)
                        if (!app.StaticAnalysisSignals.Any(existing => existing.Id == signal.Id)) app.StaticAnalysisSignals.Add(signal);
                    foreach (string domain in staticResult.Domains)
                        if (!app.ObservedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase)) app.ObservedDomains.Add(domain);
                    app.DexFilesAnalyzed += staticResult.DexFilesAnalyzed;
                    app.NativeLibrariesAnalyzed += staticResult.NativeLibrariesAnalyzed;
                }
                catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or OverflowException)
                {
                    artifact.StaticAnalysisSucceeded = false;
                    allStaticSucceeded = false;
                    app.CollectionNotes.Add($"Static APK analysis failed for {remotePath}: {ex.Message}");
                }

                try
                {
                    var signature = await RunAsync(_apksignerExecutable,
                        ["verify", "--print-certs", temporaryPath], TimeSpan.FromSeconds(45), cancellationToken);
                    artifact.SignatureVerified = signature.ExitCode == 0;
                    if (signature.ExitCode == 0)
                    {
                        string output = signature.StandardOutput + "\n" + signature.StandardError;
                        string[] artifactSigners = Regex.Matches(output,
                                @"Signer #\d+ certificate SHA-256 digest:\s*([A-Fa-f0-9]{64})", RegexOptions.IgnoreCase)
                            .Select(match => match.Groups[1].Value.ToUpperInvariant())
                            .Distinct(StringComparer.Ordinal).ToArray();
                        if (artifactSigners.Length == 1)
                        {
                            artifact.SignerCertificateSha256 = artifactSigners[0];
                            signerDigests.Add(artifactSigners[0]);
                        }
                        else if (artifactSigners.Length > 1)
                            app.CollectionNotes.Add($"{remotePath}: multiple signer certificates found; a single-signer identity pin cannot be applied.");

                        if (remotePath.Equals(app.ApkPath, StringComparison.Ordinal))
                        {
                            app.ApkSignatureVerified = true;
                            baseSignatureProcessed = true;
                            if (artifactSigners.Length == 1) app.SignerCertificateSha256 = artifactSigners[0];
                            Match subject = Regex.Match(output, @"Signer #\d+ certificate DN:\s*(.+)", RegexOptions.IgnoreCase);
                            if (subject.Success) app.SignerSubject = subject.Groups[1].Value.Trim();
                            if (artifactSigners.Length == 0)
                                app.CollectionNotes.Add("apksigner verified the base APK but no signer SHA-256 digest was parsed.");
                        }
                    }
                    else
                    {
                        if (remotePath.Equals(app.ApkPath, StringComparison.Ordinal))
                        {
                            app.ApkSignatureVerified = false;
                            baseSignatureProcessed = true;
                        }
                        app.CollectionNotes.Add($"apksigner reported that APK artifact '{remotePath}' did not verify.");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    app.CollectionNotes.Add($"Signature verification unavailable for '{remotePath}' (install Android build-tools/apksigner): {ex.Message}");
                }

                if (remotePath.Equals(app.ApkPath, StringComparison.Ordinal))
                {
                    try
                    {
                        var badging = await RunAsync(_aaptExecutable, ["dump", "badging", temporaryPath], TimeSpan.FromSeconds(30), cancellationToken);
                        if (badging.ExitCode == 0)
                        {
                            Match label = Regex.Match(badging.StandardOutput, @"(?m)^application-label:'((?:\\.|[^'])*)'");
                            if (label.Success) app.AppLabel = Regex.Unescape(label.Groups[1].Value);
                            Match targetSdk = Regex.Match(badging.StandardOutput, @"(?m)^targetSdkVersion:'?(\d+)'?");
                            if (targetSdk.Success && int.TryParse(targetSdk.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int sdk))
                                app.TargetSdkVersion = sdk;
                        }
                        else app.CollectionNotes.Add("aapt could not read APK badging metadata.");
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        app.CollectionNotes.Add($"App label/target SDK unavailable (optional aapt): {ex.Message}");
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                allCollected = false;
                allStaticSucceeded = false;
                artifact.StaticAnalysisSucceeded = false;
                app.CollectionNotes.Add($"APK artifact collection failed for '{remotePath}': {ex.Message}");
            }
            finally
            {
                try { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    temporaryFileDeleted = false;
                    app.CollectionNotes.Add($"Could not delete temporary APK artifact '{remotePath}': {ex.Message}");
                }
            }
            if (!temporaryFileDeleted) allCollected = false;
        }

        app.ApkSizeBytes = totalApkSize;
        app.StaticAnalysisSucceeded = paths.Length == app.ApkArtifacts.Count && allStaticSucceeded;
        if (!string.Equals(app.ManifestPackageName, app.PackageName, StringComparison.Ordinal))
        {
            app.StaticAnalysisSucceeded = false;
            app.CollectionNotes.Add("Base APK manifest package ID does not match the installed package ID.");
        }
        if (signerDigests.Count > 1)
        {
            app.ApkSignatureVerified = false;
            app.CollectionNotes.Add("Installed APK splits have different signer certificate SHA-256 digests; accepted signer identity was withheld.");
            app.StaticAnalysisSignals.Add(new StaticAnalysisSignal
            {
                Id = "split-signer-mismatch",
                Evidence = "APK splits report different signer certificate SHA-256 digests. Verify split integrity and installation provenance."
            });
        }
        bool allArtifactsHaveConsistentSigner = paths.Length == app.ApkArtifacts.Count && app.ApkArtifacts.Count > 0 &&
            app.ApkArtifacts.All(artifact => artifact.SignatureVerified == true &&
                Regex.IsMatch(artifact.SignerCertificateSha256 ?? string.Empty, "^[A-Fa-f0-9]{64}$")) &&
            signerDigests.Count == 1;
        if (!allArtifactsHaveConsistentSigner)
        {
            app.SignerCertificateSha256 = null;
            if (paths.Length > 1)
                app.CollectionNotes.Add("Accepted signer identity was withheld because every installed APK split did not yield the same verified signer certificate digest.");
        }
        if (!baseSignatureProcessed && app.ApkSignatureVerified is null)
            app.CollectionNotes.Add("Base APK signature verification was unavailable.");
        app.RequestedPermissions.Sort(StringComparer.Ordinal);
        app.ObservedDomains.Sort(StringComparer.OrdinalIgnoreCase);
        app.DeepApkAnalysisSucceeded = allCollected && allStaticSucceeded;
        return app.DeepApkAnalysisSucceeded.Value;
    }

    public async Task<string> UninstallForCurrentUserAsync(string serial, int userId, string packageName, CancellationToken cancellationToken = default)
    {
        ValidatePackageName(packageName);
        string output = await AdbAsync(serial, TimeSpan.FromSeconds(45), cancellationToken,
            "shell", "pm", "uninstall", "--user", userId.ToString(CultureInfo.InvariantCulture), packageName);
        if (!output.Contains("Success", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Android did not confirm removal: {output.Trim()}");
        return output.Trim();
    }

    private static void ParseMetadata(string dump, AppPackageInfo app)
    {
        app.FirstInstallTime = ParseDate(Regex.Match(dump, @"(?m)^\s*firstInstallTime=(.+?)\s*$"));
        app.LastUpdateTime = ParseDate(Regex.Match(dump, @"(?m)^\s*lastUpdateTime=(.+?)\s*$"));

        Match versionName = Regex.Match(dump, @"(?m)^\s*versionName=([^\s]+)");
        if (versionName.Success) app.VersionName = versionName.Groups[1].Value;
        Match versionCode = Regex.Match(dump, @"(?m)^\s*versionCode=(\d+)");
        if (versionCode.Success && long.TryParse(versionCode.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long code))
            app.VersionCode = code;
        Match installer = Regex.Match(dump, @"(?m)^\s*installerPackageName=([^\s]+)");
        if (installer.Success && !installer.Groups[1].Value.Equals("null", StringComparison.OrdinalIgnoreCase))
            app.InstallerPackageName = installer.Groups[1].Value;

        MatchCollection flagMatches = Regex.Matches(dump, @"(?:^|\s)flags=\[([^\]]*)\]", RegexOptions.Multiline);
        app.SystemClassificationKnown = flagMatches.Count > 0;
        foreach (Match flags in flagMatches)
        {
            string values = flags.Groups[1].Value;
            app.IsSystemApp |= Regex.IsMatch(values, @"(?:^|\s)SYSTEM(?:\s|$)");
            app.IsUpdatedSystemApp |= Regex.IsMatch(values, @"(?:^|\s)UPDATED_SYSTEM_APP(?:\s|$)");
        }
        if (!app.SystemClassificationKnown)
            app.CollectionNotes.Add("PackageManager system/user classification could not be parsed; deletion eligibility will be withheld.");
    }

    private static void ParsePermissions(string dump, AppPackageInfo app)
    {
        bool inRequested = false;
        foreach (string rawLine in dump.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("requested permissions:", StringComparison.OrdinalIgnoreCase))
            {
                inRequested = true;
                continue;
            }
            if (inRequested && (line.Length == 0 || line.EndsWith(':') ||
                                line.StartsWith("install permissions:", StringComparison.OrdinalIgnoreCase) ||
                                line.StartsWith("runtime permissions:", StringComparison.OrdinalIgnoreCase)))
            {
                inRequested = false;
            }
            if (inRequested && PermissionPattern.IsMatch(line)) app.RequestedPermissions.Add(line);

            Match granted = Regex.Match(line, @"^([A-Za-z0-9_.]+):\s*granted=true\b", RegexOptions.IgnoreCase);
            if (granted.Success && (PermissionPattern.IsMatch(granted.Groups[1].Value) ||
                                    granted.Groups[1].Value.StartsWith("android.permission.", StringComparison.Ordinal)))
                app.GrantedPermissions.Add(granted.Groups[1].Value);
        }
        app.RequestedPermissions.Sort(StringComparer.Ordinal);
        app.GrantedPermissions.Sort(StringComparer.Ordinal);
    }

    private static DateTimeOffset? ParseDate(Match match)
    {
        if (!match.Success) return null;
        return DateTimeOffset.TryParse(match.Groups[1].Value.Trim(), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeLocal, out DateTimeOffset value) ? value : null;
    }

    private static void ValidatePackageName(string packageName)
    {
        if (!PackagePattern.IsMatch(packageName)) throw new ArgumentException("Invalid Android package id.", nameof(packageName));
    }

    private async Task<string> AdbAsync(string serial, TimeSpan timeout, CancellationToken cancellationToken, params string[] command)
    {
        var args = new List<string> { "-s", serial };
        args.AddRange(command);
        var result = await RunAsync(_adbExecutable, args, timeout, cancellationToken);
        EnsureSuccess(result, _adbExecutable);
        return result.StandardOutput;
    }

    private static void EnsureSuccess(ProcessResult result, string executable)
    {
        if (result.ExitCode != 0)
            throw new InvalidOperationException($"{executable} failed (exit {result.ExitCode}): " +
                (string.IsNullOrWhiteSpace(result.StandardError) ? result.StandardOutput.Trim() : result.StandardError.Trim()));
    }

    private static async Task<ProcessResult> RunAsync(
        string executable, IEnumerable<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        string[] args = arguments.ToArray();
        bool isBatchFile = OperatingSystem.IsWindows() &&
            (Path.GetExtension(executable).Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
             Path.GetExtension(executable).Equals(".cmd", StringComparison.OrdinalIgnoreCase));

        var start = new ProcessStartInfo
        {
            FileName = isBatchFile
                ? (Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe")
                : executable,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        string bundledJavaBin = Path.Combine(AppContext.BaseDirectory, "tools", "jre", "bin");
        if (Directory.Exists(bundledJavaBin))
        {
            string existingPath = start.Environment.TryGetValue("PATH", out string? path)
                ? path ?? string.Empty
                : string.Empty;
            start.Environment["PATH"] = bundledJavaBin + Path.PathSeparator + existingPath;
        }

        if (isBatchFile)
        {
            string command = string.Join(" ", new[] { executable }.Concat(args).Select(QuoteCmdArgument));
            start.Arguments = $"/d /s /c \"{command}\"";
        }
        else
        {
            foreach (string argument in args) start.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = start };
        try
        {
            if (!process.Start()) throw new InvalidOperationException($"Could not start {executable}.");
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new InvalidOperationException($"Cannot start '{executable}'. Ensure it is installed and on PATH.", ex);
        }

        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        try
        {
            await process.WaitForExitAsync(linkedCts.Token);
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            if (cancellationToken.IsCancellationRequested) throw;
            throw new TimeoutException($"'{executable}' timed out after {timeout}.");
        }

        return new ProcessResult(process.ExitCode, await stdoutTask, await stderrTask);
    }

    private static string QuoteCmdArgument(string value)
    {
        if (value.IndexOfAny(['"', '%', '!', '\r', '\n']) >= 0)
            throw new ArgumentException("A batch-tool argument contains an unsupported character.", nameof(value));
        return $"\"{value}\"";
    }

    private sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError);
}
