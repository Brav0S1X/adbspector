using System.Collections.Generic;

namespace ADBspector.Core;

public enum ThreatLevel
{
    Informational,
    Low,
    Medium,
    High,
    Critical
}

public sealed class AppPackageInfo
{
    public string PackageName { get; init; } = string.Empty;
    public string ApkPath { get; set; } = "unknown";
    public List<string> ApkPaths { get; init; } = new();
    public string? AppLabel { get; set; }
    public int? TargetSdkVersion { get; set; }
    public long? ApkSizeBytes { get; set; }
    public bool IsSystemApp { get; set; }
    public bool SystemClassificationKnown { get; set; }
    public bool IsUpdatedSystemApp { get; set; }
    public string? InstallerPackageName { get; set; }
    public string? VersionName { get; set; }
    public long? VersionCode { get; set; }
    public DateTimeOffset? FirstInstallTime { get; set; }
    public DateTimeOffset? LastUpdateTime { get; set; }
    public bool? HasLauncherActivity { get; set; }
    public bool? IsProcessRunning { get; set; }
    public List<string> RequestedPermissions { get; init; } = new();
    public List<string> GrantedPermissions { get; init; } = new();
    public bool? AccessibilityEnabled { get; set; }
    public bool? OverlayAllowed { get; set; }
    public bool HasBootCompletedReceiver { get; set; }
    public string? ApkSha256 { get; set; }
    public bool? DeepApkAnalysisSucceeded { get; set; }
    public bool? ApkSignatureVerified { get; set; }
    public bool? StaticAnalysisSucceeded { get; set; }
    public string? ManifestPackageName { get; set; }
    public bool? IsDebuggable { get; set; }
    public bool? UsesCleartextTraffic { get; set; }
    public int DexFilesAnalyzed { get; set; }
    public int NativeLibrariesAnalyzed { get; set; }
    public int ExportedComponentCount { get; set; }
    public int UnprotectedExportedComponentCount { get; set; }
    public List<ApkArtifactInfo> ApkArtifacts { get; init; } = new();
    public List<StaticAnalysisSignal> StaticAnalysisSignals { get; init; } = new();
    public List<string> ObservedDomains { get; init; } = new();
    public string? SignerCertificateSha256 { get; set; }
    public string? SignerSubject { get; set; }
    public DeviceIntegrityContext? DeviceIntegrity { get; set; }
    public bool SystemImageIdentityVerified { get; set; }
    public string IdentityStatus { get; set; } = "Unknown";
    public List<string> CollectionNotes { get; init; } = new();
}

public sealed class ApkArtifactInfo
{
    public string DevicePath { get; init; } = string.Empty;
    public long? SizeBytes { get; set; }
    public string? Sha256 { get; set; }
    public bool? StaticAnalysisSucceeded { get; set; }
    public bool? SignatureVerified { get; set; }
    public string? SignerCertificateSha256 { get; set; }
}

public sealed class StaticAnalysisSignal
{
    public string Id { get; init; } = string.Empty;
    public string Evidence { get; init; } = string.Empty;
}

public sealed class DeviceIntegrityContext
{
    public string? VerifiedBootState { get; init; }
    public bool? BootloaderLocked { get; init; }
    public string? VbmetaDeviceState { get; init; }
    public bool IsVerifiedBootAndLocked =>
        string.Equals(VerifiedBootState, "green", StringComparison.OrdinalIgnoreCase) && BootloaderLocked == true;
}

public sealed class ScanFinding
{
    public string Id { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public ThreatLevel Severity { get; init; }
    public int Points { get; init; }
    public string Evidence { get; init; } = string.Empty;
}

public sealed class ScanReport
{
    public string PackageName { get; init; } = string.Empty;
    public string ApkPath { get; set; } = "unknown";
    public bool IsSystemApp { get; set; }
    public bool IsAllowlisted { get; set; }
    public bool SignerMismatch { get; set; }
    public string? AllowlistNote { get; set; }
    public string IdentityStatus { get; set; } = "Unknown";
    public string IdentityEvidence { get; set; } = "";
    public int RiskScore { get; set; }
    public ThreatLevel Level { get; set; }
    public bool IsFlagged { get; set; }
    public List<ScanFinding> Findings { get; } = new();
    public List<string> CollectionNotes { get; } = new();
    public AppPackageInfo? App { get; set; }
}

public sealed class AllowlistEntry
{
    public string PackageName { get; init; } = string.Empty;
    public string CertificateSha256 { get; init; } = string.Empty;
    public string? Publisher { get; init; }
    public string? VerificationSource { get; init; }
    public string? Note { get; init; }
}

public sealed class AllowlistConfiguration
{
    public int SchemaVersion { get; init; } = 1;
    public List<AllowlistEntry> Entries { get; init; } = new();
}

public sealed class ThreatIntelConfiguration
{
    public int SchemaVersion { get; init; } = 1;
    public List<Sha256Indicator> Sha256Indicators { get; init; } = new();
    public List<PackageIndicator> PackageIndicators { get; init; } = new();
    public List<DomainIndicator> DomainIndicators { get; init; } = new();
}

public sealed class Sha256Indicator
{
    public string Sha256 { get; init; } = string.Empty;
    public string? ThreatName { get; init; }
    public string? Source { get; init; }
    public string? Note { get; init; }
}

public sealed class PackageIndicator
{
    public string PackageName { get; init; } = string.Empty;
    public string? ThreatName { get; init; }
    public string? Source { get; init; }
    public string? Note { get; init; }
}

public sealed class DomainIndicator
{
    public string Domain { get; init; } = string.Empty;
    public string? ThreatName { get; init; }
    public string? Source { get; init; }
    public string? Note { get; init; }
}