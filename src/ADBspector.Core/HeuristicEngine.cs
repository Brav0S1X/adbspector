using System.Text.RegularExpressions;

namespace ADBspector.Core;

public sealed class HeuristicEngine
{
    private static readonly HashSet<string> SmsPermissions = new(StringComparer.Ordinal)
    {
        "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
        "android.permission.RECEIVE_MMS", "android.permission.RECEIVE_WAP_PUSH"
    };
    private static readonly HashSet<string> HighRiskInstallPermissions = new(StringComparer.Ordinal)
    {
        "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.DELETE_PACKAGES",
        "android.permission.INSTALL_PACKAGES"
    };
    private static readonly string[] KnownBrandRoots =
    [
        "com.google", "com.android", "com.whatsapp", "com.facebook", "com.instagram", "com.microsoft",
        "com.telegram", "org.telegram", "com.paypal", "com.amazon", "com.samsung", "com.bank"
    ];

    public ScanReport Analyze(
        AppPackageInfo app,
        IReadOnlyList<AllowlistEntry>? allowlist = null,
        ThreatIntelConfiguration? threatIntel = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        var report = new ScanReport
        {
            PackageName = app.PackageName,
            ApkPath = app.ApkPath,
            IsSystemApp = app.IsSystemApp,
            App = app
        };
        report.CollectionNotes.AddRange(app.CollectionNotes);

        bool isExplicitlyAllowlisted = TryAllowlist(app, allowlist ?? [], report);
        app.SystemImageIdentityVerified = app.IsSystemApp && app.SystemClassificationKnown &&
            app.DeviceIntegrity?.IsVerifiedBootAndLocked == true && app.ApkSignatureVerified == true &&
            IsValidSha256(app.SignerCertificateSha256);
        app.IdentityStatus = report.SignerMismatch ? "SignerMismatch" : isExplicitlyAllowlisted ? "LocalSignerPinMatched" :
            app.SystemImageIdentityVerified ? "VerifiedSystemImage" :
            app.IsSystemApp ? "SystemPackageUnverified" :
            app.ApkSignatureVerified == true && IsValidSha256(app.SignerCertificateSha256)
                ? "SignerObservedNotAttributed" : "Unknown";
        report.IdentityStatus = app.IdentityStatus;
        report.IdentityEvidence = app.IdentityStatus switch
        {
            "SignerMismatch" => "Observed APK signer does not match the locally pinned signer for this exact package.",
            "LocalSignerPinMatched" => report.AllowlistNote ?? "Exact package + signer certificate matched a local administrative pin; publisher attribution depends on pin provenance.",
            "VerifiedSystemImage" => $"PackageManager system classification; Verified Boot={app.DeviceIntegrity?.VerifiedBootState}; bootloader locked; apksigner verified signer SHA-256={NormalizeSha256(app.SignerCertificateSha256 ?? string.Empty)}. This binds the app to the device's verified system image, not an independent company identity claim.",
            "SystemPackageUnverified" => "PackageManager reports a system package, but locked green Verified Boot and verified APK signer evidence are not both available; identity is not cryptographically established.",
            "SignerObservedNotAttributed" => $"APK signature verified; signer SHA-256={NormalizeSha256(app.SignerCertificateSha256 ?? string.Empty)}. No trusted publisher attribution is configured.",
            _ => "No adequate signer or verified system-image evidence was collected; package name is not an identity proof."
        };
        var points = new Dictionary<string, int>(StringComparer.Ordinal);
        if (report.SignerMismatch) points["allowlist-signer-mismatch"] = 50;
        var findings = new List<ScanFinding>();

        void Add(string id, string category, ThreatLevel severity, int score, string evidence)
        {
            if (score <= 0) return;
            points[id] = Math.Min(score, points.GetValueOrDefault(id) + score);
            findings.Add(new ScanFinding { Id = id, Category = category, Severity = severity, Points = score, Evidence = evidence });
        }

        bool Granted(string permission) => app.GrantedPermissions.Contains("android.permission." + permission, StringComparer.Ordinal);
        bool Requested(string permission) => app.RequestedPermissions.Contains("android.permission." + permission, StringComparer.Ordinal);
        var smsGranted = app.GrantedPermissions.Where(SmsPermissions.Contains).ToArray();
        var smsRequested = app.RequestedPermissions.Where(SmsPermissions.Contains).ToArray();

        if (app.HasLauncherActivity == false)
            Add("no-launcher", "Visibility", ThreatLevel.Informational, 2,
                "No MAIN/LAUNCHER activity resolved. Headless/companion apps can be legitimate; this alone is not a malware indicator.");

        if (app.AccessibilityEnabled == true)
            Add("accessibility-enabled", "Sensitive capability", ThreatLevel.High, 24,
                "An accessibility service belonging to this package is enabled in Android settings; this powerful feature can be legitimate but merits review.");

        if (app.OverlayAllowed == true)
            Add("overlay-enabled", "Sensitive capability", ThreatLevel.Medium, 8,
                "SYSTEM_ALERT_WINDOW AppOp is allowed. Overlay access can be abused for deceptive screens, but is common in legitimate apps.");

        if (smsGranted.Length > 0)
            Add("sms-granted", "Sensitive capability", ThreatLevel.High, Math.Min(22, 12 + (smsGranted.Length - 1) * 3),
                "Granted SMS-related permissions: " + string.Join(", ", smsGranted) + ". Check whether this capability matches the app's purpose.");
        else if (smsRequested.Length > 0)
            Add("sms-requested", "Sensitive capability", ThreatLevel.Low, 4,
                "SMS-related permissions are requested but were not confirmed as granted: " + string.Join(", ", smsRequested) + ".");

        if (app.AccessibilityEnabled == true && smsGranted.Length > 0)
            Add("accessibility-sms-combination", "Capability combination", ThreatLevel.Critical, 22,
                "Enabled accessibility plus granted SMS access is a high-risk combination seen in some credential/OTP theft campaigns; it is a pattern, not proof of malicious behavior.");

        if (app.AccessibilityEnabled == true && app.OverlayAllowed == true)
            Add("accessibility-overlay-combination", "Capability combination", ThreatLevel.High, 12,
                "Accessibility and overlay capabilities are both active, increasing the potential impact of abuse.");

        if (Granted("READ_CONTACTS") || Granted("WRITE_CONTACTS"))
            Add("contacts-granted", "Privacy capability", ThreatLevel.Low, 4,
                "Granted contacts permission(s): " + string.Join(", ", app.GrantedPermissions.Where(p =>
                    p is "android.permission.READ_CONTACTS" or "android.permission.WRITE_CONTACTS")) + ". This may be required by messaging or address-book features.");
        else if (Requested("READ_CONTACTS") || Requested("WRITE_CONTACTS"))
            Add("contacts-requested", "Privacy capability", ThreatLevel.Informational, 1,
                "Contacts permission requested but no grant was confirmed.");

        string[] otherGranted = ["CAMERA", "RECORD_AUDIO", "READ_CALL_LOG", "READ_PHONE_STATE", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"];
        string[] foundGranted = otherGranted.Where(Granted).Select(p => "android.permission." + p).ToArray();
        if (foundGranted.Length > 0)
            Add("other-sensitive-grants", "Privacy capability", ThreatLevel.Low, Math.Min(9, foundGranted.Length * 3),
                "Other granted sensitive capabilities: " + string.Join(", ", foundGranted) + ". Review against expected app functionality.");

        bool installGranted = app.GrantedPermissions.Any(HighRiskInstallPermissions.Contains);
        bool installRequested = app.RequestedPermissions.Any(HighRiskInstallPermissions.Contains);
        if (installGranted || installRequested)
            Add("package-install-capability", "Installation capability", installGranted ? ThreatLevel.Medium : ThreatLevel.Low,
                installGranted ? 8 : 3,
                "The package declares permission(s) related to installing/deleting packages" +
                (installGranted ? " (grant state reported)." : " (request only; grant not confirmed)."));

        if (app.HasBootCompletedReceiver && (smsGranted.Length > 0 || smsRequested.Length > 0 || app.AccessibilityEnabled == true))
            Add("boot-sensitive-combination", "Persistence pattern", ThreatLevel.Medium, 7,
                "A BOOT_COMPLETED receiver is present alongside a sensitive capability. This can support persistence but is also used for legitimate startup behavior.");

        if (app.IsProcessRunning == true && app.HasLauncherActivity == false)
            Add("running-without-launcher", "Visibility", ThreatLevel.Low, 3,
                "A process was observed while no launcher activity resolved. Background services can be legitimate; verify the package purpose.");

        if (!app.IsSystemApp && IsBrandLookalike(app.PackageName, out string? similarRoot))
            Add("package-brand-lookalike", "Package-name resemblance", ThreatLevel.Medium, 14,
                $"Package namespace '{app.PackageName}' resembles protected brand namespace '{similarRoot}'. This is a name-based lead only; verify publisher/signature before drawing conclusions.");

        if (app.ApkSignatureVerified == false)
            Add("apk-signature-invalid", "APK integrity", ThreatLevel.High, 30,
                "apksigner did not verify the pulled APK. Confirm the APK path and verifier output; a failed verification is not by itself an attribution to a specific threat.");
        if (app.ApkSignatureVerified == true && !IsValidSha256(app.SignerCertificateSha256))
            report.CollectionNotes.Add("APK signature verified, but the signer certificate SHA-256 was missing or malformed and was not used for identity matching.");

        if (!string.IsNullOrWhiteSpace(app.ApkSha256) && !Regex.IsMatch(app.ApkSha256, "^[A-Fa-f0-9]{64}$"))
            report.CollectionNotes.Add("Collected APK SHA-256 did not match the expected 64-hex format and was not used for IoC matching.");

        AddThreatIntelFindings(app, threatIntel, Add);

        int rawScore = points.Values.Sum();
        report.RiskScore = Math.Clamp(rawScore, 0, 100);
        report.Findings.AddRange(findings.OrderByDescending(f => f.Points).ThenBy(f => f.Id, StringComparer.Ordinal));
        report.IsFlagged = report.Findings.Count > 0;

        report.Level = report.RiskScore switch
        {
            >= 70 => ThreatLevel.Critical,
            >= 45 => ThreatLevel.High,
            >= 25 => ThreatLevel.Medium,
            >= 10 => ThreatLevel.Low,
            _ => ThreatLevel.Informational
        };
        if (report.SignerMismatch || report.Findings.Any(f => f.Id.StartsWith("ioc-", StringComparison.Ordinal)))
            report.Level = ThreatLevel.Critical;
        return report;
    }

    public static bool TryAllowlist(AppPackageInfo app, IReadOnlyList<AllowlistEntry> allowlist, ScanReport report)
    {
        AllowlistEntry[] entries = allowlist.Where(e => e.PackageName.Equals(app.PackageName, StringComparison.Ordinal)).ToArray();
        if (entries.Length == 0 || app.ApkSignatureVerified != true || !IsValidSha256(app.SignerCertificateSha256)) return false;
        string signer = NormalizeSha256(app.SignerCertificateSha256 ?? string.Empty);
        AllowlistEntry? validEntry = entries.FirstOrDefault(e => IsValidSha256(e.CertificateSha256) &&
            NormalizeSha256(e.CertificateSha256 ?? string.Empty).Equals(signer, StringComparison.Ordinal));
        if (validEntry is not null)
        {
            report.IsAllowlisted = true;
            string publisher = string.IsNullOrWhiteSpace(validEntry.Publisher) ? "publisher unspecified" : validEntry.Publisher;
            string source = string.IsNullOrWhiteSpace(validEntry.VerificationSource)
                ? "verification source unspecified" : $"source: {validEntry.VerificationSource}";
            report.AllowlistNote = validEntry.Note ?? $"Local exact package + signer pin ({publisher}; {source}); attribution depends on how the local pin was verified.";
            return true;
        }
        AllowlistEntry? expected = entries.FirstOrDefault(e => IsValidSha256(e.CertificateSha256));
        if (expected is null) return false;
        report.SignerMismatch = true;
        report.Findings.Add(new ScanFinding
        {
            Id = "allowlist-signer-mismatch",
            Category = "Signer identity mismatch",
            Severity = ThreatLevel.Critical,
            Points = 50,
            Evidence = $"Package '{app.PackageName}' matches an allowlist entry, but signer SHA-256 differs. Expected {NormalizeSha256(expected.CertificateSha256 ?? string.Empty)}, observed {signer}. Verify distribution source before acting."
        });
        return false;
    }

    private static void AddThreatIntelFindings(AppPackageInfo app, ThreatIntelConfiguration? database,
        Action<string, string, ThreatLevel, int, string> add)
    {
        if (database is null) return;
        if (!string.IsNullOrWhiteSpace(app.ApkSha256) && Regex.IsMatch(app.ApkSha256, "^[A-Fa-f0-9]{64}$"))
        {
            Sha256Indicator? match = database.Sha256Indicators.FirstOrDefault(i =>
                Regex.IsMatch(i.Sha256 ?? string.Empty, "^[A-Fa-f0-9]{64}$") &&
                NormalizeSha256(i.Sha256 ?? string.Empty).Equals(NormalizeSha256(app.ApkSha256), StringComparison.Ordinal));
            if (match is not null)
                add("ioc-sha256", "Local threat-intelligence match", ThreatLevel.Critical, 99,
                    $"APK SHA-256 matched a configured indicator{FormatIndicator(match.ThreatName, match.Source, match.Note)}. Validate the source and hash provenance before remediation.");
        }

        PackageIndicator? packageMatch = database.PackageIndicators.FirstOrDefault(i =>
            !string.IsNullOrWhiteSpace(i.PackageName) && i.PackageName.Equals(app.PackageName, StringComparison.Ordinal));
        if (packageMatch is not null)
            add("ioc-package", "Local threat-intelligence match", ThreatLevel.Critical, 99,
                $"Package ID matched a configured indicator{FormatIndicator(packageMatch.ThreatName, packageMatch.Source, packageMatch.Note)}. Package-name matches can be recycled or spoofed; validate the source.");
    }

    private static string FormatIndicator(string? threat, string? source, string? note)
    {
        var details = new[] { threat is null ? null : "threat=" + threat, source is null ? null : "source=" + source, note }
            .Where(value => !string.IsNullOrWhiteSpace(value));
        string joined = string.Join("; ", details);
        return joined.Length == 0 ? string.Empty : " (" + joined + ")";
    }

    private static string NormalizeSha256(string value) => value.Replace(":", string.Empty, StringComparison.Ordinal).Trim().ToUpperInvariant();

    private static bool IsValidSha256(string? value) =>
        !string.IsNullOrWhiteSpace(value) && Regex.IsMatch(NormalizeSha256(value), "^[A-Fa-f0-9]{64}$");

    private static bool IsBrandLookalike(string packageName, out string? root)
    {
        root = null;
        string[] segments = packageName.ToLowerInvariant().Split('.');
        if (segments.Length < 2) return false;
        string prefix = string.Join('.', segments.Take(2));
        foreach (string known in KnownBrandRoots)
        {
            if (prefix.Equals(known, StringComparison.Ordinal)) continue;
            string[] knownSegments = known.Split('.');
            if (segments[0] != knownSegments[0]) continue;
            int distance = EditDistance(segments[1], knownSegments[1]);
            int threshold = knownSegments[1].Length >= 8 ? 2 : 1;
            if (distance > 0 && distance <= threshold)
            {
                root = known;
                return true;
            }
        }
        return false;
    }

    private static int EditDistance(string left, string right)
    {
        int[] previous = Enumerable.Range(0, right.Length + 1).ToArray();
        int[] current = new int[right.Length + 1];
        for (int i = 1; i <= left.Length; i++)
        {
            current[0] = i;
            for (int j = 1; j <= right.Length; j++)
                current[j] = Math.Min(Math.Min(current[j - 1] + 1, previous[j] + 1), previous[j - 1] + (left[i - 1] == right[j - 1] ? 0 : 1));
            (previous, current) = (current, previous);
        }
        return previous[right.Length];
    }
}