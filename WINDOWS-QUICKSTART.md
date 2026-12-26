# ADBspector — Windows Quick Start

ADBspector is a read-only ADB inventory and offline APK analysis tool. It performs a comprehensive scan of connected Android devices and generates detailed reports. This guide covers how to build, run, and use ADBspector on Windows.

---

## 1. Requirements

- **Windows 10/11** (64-bit)
- **.NET 9 SDK** — [Download](https://dotnet.microsoft.com/en-us/download/dotnet/9.0)
- **Android SDK Platform-Tools** (includes `adb.exe`)
- **Android SDK Build-Tools** (includes `aapt.exe` and `apksigner.bat`)
- **Java Runtime (JRE/JDK)** — for `apksigner.bat`
- **Android device** with USB debugging enabled

---

## 2. Project Structure

```
ADBspector.sln                  <-- Solution file (open in Visual Studio)
├── ADBspector.Cli/
│   └── ADBspector.Cli.csproj  <-- CLI entry point (net9.0)
├── ADBspector.Core/
│   └── ADBspector.Core.csproj <-- Core analysis library
└── publish-windows.ps1        <-- One-click bundle publisher
```

The solution file `ADBspector.sln` contains both projects. Open it in **Visual Studio 2022** or later.

---

## 3. Build from Source

Open **PowerShell** or **Windows Terminal** at the project root and run:

```powershell
# Restore dependencies
dotnet restore .\ADBspector.sln

# Build in Release mode
dotnet build .\ADBspector.Cli\ADBspector.Cli.csproj -c Release
```

Or build the entire solution:

```powershell
dotnet build .\ADBspector.sln -c Release
```

---

## 4. Run the Scanner

### Option A: Direct `dotnet run`

```powershell
dotnet run --project .\ADBspector.Cli\ADBspector.Cli.csproj -c Release
```

### Option B: Compiled executable

After building, the executable is at:

```
ADBspector.Cli\bin\Release\net9.0\ADBspector.Cli.exe
```

Run it:

```powershell
.\ADBspector.Cli\bin\Release\net9.0\ADBspector.Cli.exe
```

### Option C: Portable bundle (recommended)

Generate a self-contained bundle:

```powershell
.\publish-windows.ps1 -SdkRoot "$env:LOCALAPPDATA\Android\Sdk" -JavaHome "C:\Path\To\JDK"
```

This produces `publish\win-x64.zip`. Extract it and double-click **`Run-ADBspector.cmd`**. The bundle includes .NET runtime, ADB, Build-Tools, and Java — no separate installs needed on the target machine.

---

## 5. Command-Line Options

| Flag | Description |
|------|-------------|
| `--json <file>` | Write JSON report to specified path |
| `--html <file>` | Write HTML report to specified path |
| `--serial <id>` | Target a specific device (skip selection prompt) |
| `--allowlist <file>` | Provide an allowlist to suppress known-safe packages |
| `--ioc <file>` | Provide Indicators of Compromise for matching |
| `--remove` | Enable app removal (requires explicit confirmation) |

### Examples

```powershell
# Basic scan (interactive device selection)
dotnet run --project .\ADBspector.Cli\ADBspector.Cli.csproj

# Targeted scan with reports
dotnet run --project .\ADBspector.Cli\ADBspector.Cli.csproj -- --serial R58M123ABC --json report.json --html report.html

# Scan with IOC matching
dotnet run --project .\ADBspector.Cli\ADBspector.Cli.csproj -- --ioc iocs.txt
```

---

## 6. Understanding Reports

- **`report.json`** — Machine-readable full audit of all discovered packages.
- **`report.html`** — Human-readable report with risk scores and findings.

The main results list highlights packages with risk scores **above 40** that lack a verified system-image identity. The full audit retains all discovered packages.

> **Important:** Findings are review leads, not proof of malware. Always verify with additional analysis.

---

## 7. Safety Notes

- ADBspector is **read-only by default**. It does not modify the device.
- The `--remove` flag enables app uninstallation and requires **interactive confirmation**.
- The scan is **fully offline** — no APKs are uploaded.
- ADB authorization must be accepted on the device before scanning.
- Nonzero exit codes may indicate partial collection issues; inspect the reports.

---

## 8. Encoding

All source files and reports use **UTF-8** encoding. Ensure your terminal supports UTF-8:

```powershell
# Set console to UTF-8 (optional, for proper output)
chcp 65001
$OutputEncoding = [System.Text.Encoding]::UTF8
```

---

## 9. Troubleshooting

| Problem | Solution |
|---------|----------|
| "no devices found" | Ensure USB debugging is enabled; run `adb devices` to verify |
| "unauthorized" | Accept the ADB prompt on the device screen |
| `aapt.exe` not found | Install Android SDK Build-Tools and set the path |
| `apksigner.bat` error | Verify JAVA_HOME points to a valid JRE/JDK |
| Build fails | Ensure .NET 9 SDK is installed (`dotnet --version` should show 9.x) |

---

## 10. Quick Reference

```powershell
# Full workflow from scratch
dotnet restore .\ADBspector.sln
dotnet build .\ADBspector.Cli\ADBspector.Cli.csproj -c Release
.\ADBspector.Cli\bin\Release\net9.0\ADBspector.Cli.exe --json report.json --html report.html
```

For more details, see the [README](README.md) and inline help (`--help`).
