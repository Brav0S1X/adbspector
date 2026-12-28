# <img src="adbspector.webp" width="80" height="76" align="absmiddle" alt="ADBspector Icon"> ADBspector
[![Download Latest Release](https://img.shields.io/github/v/release/Brav0S1X/adbspector?color=2ea44f&label=Download%20spector.exe&style=for-the-badge&logo=windows)](https://github.com/Brav0S1X/adbspector/releases/latest)
> ⚡ **Quick Download:** Grab the pre-compiled standalone binary [`spector.exe`](https://github.com/Brav0S1X/adbspector/releases/latest) directly from GitHub Releases (No .NET SDK required).


ADBspector is a Windows command-line tool for read-only Android package inventory and offline static APK analysis. It helps security reviewers triage installed apps on an authorized device without modifying the device or uploading files.

<img src="https://github.com/user-attachments/assets/ef8274b6-e36a-4d16-aeaf-10b9fdfeed91" width="100%" alt="spector-screenshot" />

## What ADBspector does

- Lists packages from connected, authorized Android devices through ADB.
- Pulls APKs to a local review folder for offline inspection.
- Runs static analysis using Android SDK Build-Tools such as `aapt.exe` and `apksigner.bat`.
- Produces JSON and HTML reports with findings, package metadata, and analysis limitations.
- Keeps analysis offline by default; APKs are not uploaded to external services.

ADBspector does not enable root, bypass Android permissions, or grant elevated access. Package removal is never part of the default scan and requires the explicit `--remove` option plus interactive confirmation.

Findings are review leads for triage, not proof of malware.

## Recommended: portable Windows bundle

On a Windows build computer, install:

- .NET 9 SDK
- Android SDK Platform-Tools
- Android SDK Build-Tools, including `aapt.exe` and `apksigner.bat`
- A Windows JRE/JDK

From the project root, run PowerShell:

```powershell
.\publish-windows.ps1 -SdkRoot "$env:LOCALAPPDATA\Android\Sdk" -JavaHome "C:\Path\To\JDK"
```

The generated `publish\win-x64.zip`, when extracted to `publish\win-x64`, contains the self-contained ADBspector executable, ADB, Build-Tools, Java runtime, notices, and `Run-ADBspector.cmd`.

Copy or extract the complete folder to the scan computer, then double-click `Run-ADBspector.cmd`. The scan computer does not need separate .NET, Android SDK, or Java installations.

> Note: The bundle script has not been executed on Windows in this environment. Verify Android SDK/JDK license conditions before redistribution and preserve their included notices.

## Run from source

Install .NET 9 SDK and Android SDK Platform-Tools / Build-Tools on the Windows computer.

Connect and unlock the Android device, enable USB debugging, and accept the ADB authorization prompt.

From the project root:

```powershell
dotnet restore .\ADBspector.Cli\ADBspector.Cli.csproj
dotnet build .\ADBspector.Cli\ADBspector.Cli.csproj -c Release
.\Run-ADBspector.cmd
```

The root `Run-ADBspector.cmd` starts the automatic scan. It does not require a help command, level selection, or long arguments.

You can also run directly:

```powershell
dotnet run --project .\ADBspector.Cli\ADBspector.Cli.csproj -c Release
```

ADBspector writes both JSON and HTML reports to the current working directory:

- `report.json`
- `report.html`

If more than one authorized device is connected, ADBspector presents a numbered device selection. For a scripted run, pass the device serial explicitly:

```powershell
.\Run-ADBspector.cmd --serial DEVICE_ID
```

Use `adb devices` to inspect connected device IDs.

## Reports and safety model

The main results list is filtered to risk scores above 40 unless a package has an accepted verified system-image identity or an exact local package and signer pin.

The full audit retains all discovered packages, including excluded packages and collection failures. A low score, high score, exclusion, or collection failure is not a malware verdict by itself. Review the full audit and report limitations before making decisions.

The default scan is offline and does not upload APKs. It does not perform a filesystem scan or package removal by default.

## Optional arguments

Common options include:

```text
--json FILE       Write the JSON report to FILE.
--html FILE       Write the HTML report to FILE.
--serial ID       Select a connected device by ADB serial.
--allowlist FILE  Use an allowlist file during review.
--ioc FILE        Use an indicator-of-compromise file during review.
--remove          Explicitly enable the separate removal workflow.
```

Removal is separately selected, confirmed interactively, and not part of normal scanning.

## Operational limits

A nonzero exit code can mean that the scan completed but package collection or analysis had issues. Inspect the generated reports, especially the full package audit.

ADB authorization, Android user/profile boundaries, and manufacturer restrictions still apply. ADBspector does not request root or attempt to circumvent device protections.
