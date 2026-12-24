#!/usr/bin/env pwsh
<#
.SYNOPSIS
  pat&mat one-command installer for Windows x64 (x86_64-pc-windows-msvc).
.DESCRIPTION
  Installs the verified prebuilt Windows x64 release bundle by default (verifying version,
  PE32+ x86-64 architecture, launcher, manifest, permissions/no-reparse-point, and SHA-256
  integrity BEFORE replacing any existing installation), while preserving source installation
  (`-FromSource` + `PATMAT_REF`), zero-write `-DryRun`, non-destructive upgrades (preserving
  config, long-term cards, presets, history, and unrelated settings), and reinstall queue-gate.

  One-command usage:
    irm https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.ps1 | iex
  Or with flags:
    pwsh -NoProfile -File install.ps1 -DryRun -Json
    pwsh -NoProfile -File install.ps1 -FromSource -Ref v0.2.0
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$Json,
    [switch]$FromSource,
    [switch]$Release,
    [switch]$NoLoginAutostart,
    [switch]$PauseOldQueue,
    [string[]]$Desktop = @(),
    [string]$InstallDir = "",
    [string]$ReleaseBaseUrl = "",
    [string]$ReleaseVersion = "",
    [string]$Ref = "",
    [string]$Repo = "",
    [string]$Target = "",
    [switch]$SkipPathUpdate,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$DefaultRepo = "https://github.com/x9ggg/pat-mat"
$DefaultReleaseVersion = "0.2.0"

if ($Help) {
    Write-Host "usage: install.ps1 [-DryRun] [-Json] [-FromSource | -Release] [-NoLoginAutostart] [-PauseOldQueue] [-Desktop <client-id,...>] [-InstallDir <dir>] [-ReleaseBaseUrl <url|dir>] [-ReleaseVersion <ver>] [-Ref <ref>] [-Repo <url>] [-Target <target>] [-SkipPathUpdate] [-Help]"
    Write-Host "Environment: PATMAT_HOME, PATMAT_INSTALL_METHOD, PATMAT_RELEASE_BASE_URL, PATMAT_RELEASE_VERSION, PATMAT_TARGET, PATMAT_REPO, PATMAT_REF, PATMAT_BIN, PATMAT_DRY_RUN"
    exit 0
}

if ($FromSource -and $Release) {
    [Console]::Error.WriteLine("pat&mat: -FromSource and -Release are mutually exclusive.")
    exit 2
}

$EffectiveDryRun = [bool]$DryRun -or ($env:PATMAT_DRY_RUN -eq "1")
$UserHome = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { $env:USERPROFILE } else { $HOME }
$Dir = if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir
} elseif ($null -ne $env:PATMAT_HOME) {
    $env:PATMAT_HOME
} else {
    Join-Path $UserHome "pat-mat"
}
if ([string]::IsNullOrWhiteSpace($Dir)) {
    [Console]::Error.WriteLine("pat&mat: install_failed: PATMAT_HOME / -InstallDir must not be empty.")
    exit 1
}
$FullDir = [System.IO.Path]::GetFullPath($Dir)
$DirRoot = [System.IO.Path]::GetPathRoot($FullDir)
if ([string]::IsNullOrWhiteSpace($DirRoot) -or $FullDir.TrimEnd('\', '/').Equals($DirRoot.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    [Console]::Error.WriteLine("pat&mat: install_failed: refusing unsafe install directory '$Dir' (filesystem root).")
    exit 1
}
$Dir = $FullDir.TrimEnd('\', '/')
if (-not [string]::IsNullOrWhiteSpace($UserHome) -and $Dir.Equals($UserHome.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    [Console]::Error.WriteLine("pat&mat: install_failed: refusing unsafe install directory '$Dir' (equals user profile home).")
    exit 1
}
$RepoUrl = if (-not [string]::IsNullOrWhiteSpace($Repo)) {
    $Repo
} elseif (-not [string]::IsNullOrWhiteSpace($env:PATMAT_REPO)) {
    $env:PATMAT_REPO
} else {
    $DefaultRepo
}
$RawPinnedRef = if (-not [string]::IsNullOrEmpty($Ref)) {
    $Ref
} elseif ($null -ne $env:PATMAT_REF) {
    $env:PATMAT_REF
} else {
    ""
}
if ($RawPinnedRef -match '[\r\n]') {
    [Console]::Error.WriteLine("pat&mat: invalid PATMAT_REF (must be a single line without CR/LF)")
    exit 2
}
$PinnedRef = $RawPinnedRef.Trim()
$RelBaseEnv = if (-not [string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
    $ReleaseBaseUrl
} elseif (-not [string]::IsNullOrWhiteSpace($env:PATMAT_RELEASE_BASE_URL)) {
    $env:PATMAT_RELEASE_BASE_URL
} else {
    ""
}
$RawRelVerEnv = if (-not [string]::IsNullOrEmpty($ReleaseVersion)) {
    $ReleaseVersion
} elseif ($null -ne $env:PATMAT_RELEASE_VERSION) {
    $env:PATMAT_RELEASE_VERSION
} else {
    ""
}
if ($RawRelVerEnv -match '[\r\n]') {
    [Console]::Error.WriteLine("pat&mat: invalid PATMAT_RELEASE_VERSION (must be a single line without CR/LF)")
    exit 2
}
$RelVerEnv = $RawRelVerEnv.Trim()
$TargetOverride = if (-not [string]::IsNullOrWhiteSpace($Target)) {
    $Target
} elseif (-not [string]::IsNullOrWhiteSpace($env:PATMAT_TARGET)) {
    $env:PATMAT_TARGET
} else {
    ""
}

$Method = if ($FromSource) {
    "source"
} elseif ($Release) {
    "release"
} elseif (-not [string]::IsNullOrWhiteSpace($env:PATMAT_INSTALL_METHOD)) {
    $env:PATMAT_INSTALL_METHOD.Trim().ToLowerInvariant()
} else {
    "auto"
}

if ($Method -notin @("auto", "release", "source")) {
    [Console]::Error.WriteLine("pat&mat: invalid PATMAT_INSTALL_METHOD=$Method (expected auto, release, or source)")
    exit 2
}

function Test-ReleaseVersionRef {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $false }
    if ($Raw -match '[\r\n]') { return $false }
    return ($Raw.Trim() -cmatch '\Av?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?\z')
}

function Remove-SingleLeadingV {
    param([string]$Raw)
    $t = $Raw.Trim()
    if ($t.StartsWith("v", [System.StringComparison]::Ordinal)) {
        return $t.Substring(1)
    }
    return $t
}

if (-not [string]::IsNullOrWhiteSpace($RelVerEnv) -and -not (Test-ReleaseVersionRef -Raw $RelVerEnv)) {
    [Console]::Error.WriteLine("pat&mat: invalid PATMAT_RELEASE_VERSION=$RelVerEnv (expected semver version like 0.2.0)")
    exit 2
}

if (-not [string]::IsNullOrWhiteSpace($RelVerEnv) -and -not [string]::IsNullOrWhiteSpace($PinnedRef)) {
    if (-not (Test-ReleaseVersionRef -Raw $PinnedRef) -or (Remove-SingleLeadingV -Raw $RelVerEnv) -ne (Remove-SingleLeadingV -Raw $PinnedRef)) {
        [Console]::Error.WriteLine("pat&mat: conflicting PATMAT_RELEASE_VERSION=$RelVerEnv and PATMAT_REF=$PinnedRef (pass a matching release version, or clear PATMAT_RELEASE_VERSION before using -FromSource)")
        exit 2
    }
}

$EffectiveMethod = $Method
if ($EffectiveMethod -eq "release") {
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef) -and -not (Test-ReleaseVersionRef -Raw $PinnedRef)) {
        [Console]::Error.WriteLine("pat&mat: PATMAT_REF=$PinnedRef is a branch or commit, not a release version; rerun with -FromSource (PATMAT_INSTALL_METHOD=source)")
        exit 2
    }
} elseif ($EffectiveMethod -eq "auto") {
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef) -and -not (Test-ReleaseVersionRef -Raw $PinnedRef)) {
        if (-not [string]::IsNullOrWhiteSpace($RelBaseEnv)) {
            [Console]::Error.WriteLine("pat&mat: conflicting PATMAT_RELEASE_BASE_URL with non-release PATMAT_REF=$PinnedRef; unset PATMAT_RELEASE_BASE_URL or use -FromSource")
            exit 2
        }
        $EffectiveMethod = "source"
    } elseif (-not [string]::IsNullOrWhiteSpace($RelBaseEnv)) {
        $EffectiveMethod = "release"
    } elseif ($RepoUrl -ne $DefaultRepo -or (Test-Path -LiteralPath (Join-Path $Dir ".git") -PathType Container)) {
        $EffectiveMethod = "source"
    } else {
        $EffectiveMethod = "release"
    }
}

function Resolve-TargetPlatform {
    if (-not [string]::IsNullOrWhiteSpace($TargetOverride)) {
        $norm = $TargetOverride.Trim().ToLowerInvariant()
        if ($norm -in @("windows-x64", "windows-x86_64", "x86_64-pc-windows-msvc")) {
            return "windows-x64"
        }
        throw "Unsupported Windows installer target '$TargetOverride' (expected windows-x64)."
    }
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    if ($arch -ne "x64" -and $env:PROCESSOR_ARCHITECTURE -ne "AMD64") {
        throw "Unsupported Windows architecture '$arch' for prebuilt release bundle (supported: windows-x64); rerun with -FromSource."
    }
    return "windows-x64"
}

function Resolve-ReleaseVersion {
    if (-not [string]::IsNullOrWhiteSpace($RelVerEnv)) {
        return Remove-SingleLeadingV -Raw $RelVerEnv
    }
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef) -and (Test-ReleaseVersionRef -Raw $PinnedRef)) {
        return Remove-SingleLeadingV -Raw $PinnedRef
    }
    return $DefaultReleaseVersion
}

function Write-InstallError {
    param([string]$Message, [string]$NextStep = "Retry the download or rerun install.ps1 -FromSource (supports PATMAT_REF).")
    if ($Json) {
        $doc = [ordered]@{
            ok    = $false
            error = [ordered]@{
                code      = "install_failed"
                exit_code = 1
                stage     = "install"
                message   = $Message
                next_step = $NextStep
            }
        }
        Write-Output ($doc | ConvertTo-Json -Depth 6)
    } else {
        [Console]::Error.WriteLine("pat&mat: install_failed: $Message")
        [Console]::Error.WriteLine("  $NextStep")
    }
}

function Fetch-Artifact {
    param([string]$Base, [string]$Name, [string]$Dest)
    if ($Base.StartsWith("file://", [System.StringComparison]::OrdinalIgnoreCase)) {
        $localBase = ([Uri]$Base).LocalPath
        $src = Join-Path $localBase $Name
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
            throw "Local artifact not found: $src"
        }
        $fi = Get-Item -LiteralPath $src
        if ($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing symlink/reparse point artifact: $src"
        }
        Copy-Item -LiteralPath $src -Destination $Dest -Force
        return
    }
    if ([System.IO.Path]::IsPathRooted($Base) -or (Test-Path -LiteralPath $Base -PathType Container)) {
        $src = Join-Path $Base $Name
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
            throw "Local artifact not found: $src"
        }
        $fi = Get-Item -LiteralPath $src
        if ($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing symlink/reparse point artifact: $src"
        }
        Copy-Item -LiteralPath $src -Destination $Dest -Force
        return
    }
    $url = $Base.TrimEnd("/") + "/" + $Name
    Invoke-WebRequest -Uri $url -OutFile $Dest -UseBasicParsing
}

function Verify-ArchiveSha256Sums {
    param([string]$SumsFile, [string]$ArchiveFile, [string]$ArchiveName)
    $expected = ""
    $count = 0
    foreach ($rawLine in [System.IO.File]::ReadAllLines($SumsFile)) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?\.?/?(.+)$') {
            $digest = $Matches[1].ToLowerInvariant()
            $fname = $Matches[2].Trim()
            if ($fname -eq $ArchiveName) {
                $expected = $digest
                $count += 1
            }
        }
    }
    if ($count -ne 1 -or [string]::IsNullOrWhiteSpace($expected)) {
        throw "SHA256SUMS missing unique checksum entry for $ArchiveName (existing installation untouched)"
    }
    $actual = (Get-FileHash -LiteralPath $ArchiveFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "archive SHA-256 mismatch for $ArchiveName (expected $expected, got $actual; existing installation untouched)"
    }
}

function Expand-ZipSafely {
    param([string]$ZipPath, [string]$DestDir)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $fullDest = [System.IO.Path]::GetFullPath($DestDir)
    if (-not $fullDest.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $fullDest += [System.IO.Path]::DirectorySeparatorChar
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            $entryNorm = $entry.FullName -replace "\\", "/"
            if ($entryNorm.StartsWith("/") -or $entryNorm -match '^[A-Za-z]:' -or $entryNorm -match '(^|/)\.\.(/|$)') {
                throw "archive contains unsafe path traversal entry '$($entry.FullName)' (existing installation untouched)"
            }
            $unixModeType = ($entry.ExternalAttributes -shr 16) -band 0xF000
            if ($unixModeType -eq 0xA000) {
                throw "archive contains disallowed symlink entry '$($entry.FullName)' (existing installation untouched)"
            }
            $targetPath = [System.IO.Path]::GetFullPath((Join-Path $DestDir ($entryNorm -replace "/", [System.IO.Path]::DirectorySeparatorChar)))
            if (-not $targetPath.StartsWith($fullDest, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "archive entry '$($entry.FullName)' escapes staging directory (existing installation untouched)"
            }
            if ($entryNorm.EndsWith("/")) {
                New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
            } else {
                $parent = Split-Path -Parent $targetPath
                if (-not [string]::IsNullOrWhiteSpace($parent)) {
                    New-Item -ItemType Directory -Path $parent -Force | Out-Null
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
            }
        }
    } finally {
        $zip.Dispose()
    }
}

function Assert-StagedPe64X86_64 {
    param([string]$ExePath)
    $fs = [System.IO.File]::OpenRead($ExePath)
    try {
        $buf = New-Object byte[] 4096
        $n = $fs.Read($buf, 0, $buf.Length)
    } finally {
        $fs.Dispose()
    }
    if ($n -lt 0x40 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) {
        throw "staged binary '$ExePath' is not a valid PE executable (MZ header missing)"
    }
    $peOff = [BitConverter]::ToUInt32($buf, 0x3C)
    if ($peOff + 6 -gt $n) {
        throw "staged binary '$ExePath' has truncated PE header"
    }
    if ($buf[$peOff] -ne 0x50 -or $buf[$peOff + 1] -ne 0x45 -or $buf[$peOff + 2] -ne 0 -or $buf[$peOff + 3] -ne 0) {
        throw "staged binary '$ExePath' has invalid PE signature"
    }
    $machine = [BitConverter]::ToUInt16($buf, $peOff + 4)
    if ($machine -ne 0x8664) {
        throw ("staged binary architecture 0x{0:x4} does not match expected Windows x64 (0x8664)" -f $machine)
    }
}

function Assert-StagedBundlePreExecChecks {
    param([string]$StageDir, [string]$ExpectedVersion)
    # 1. Reject any symlink / junction / reparse point anywhere in staged bundle.
    foreach ($item in Get-ChildItem -LiteralPath $StageDir -Recurse -Force) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "staged release bundle contains symlink/reparse point '$($item.FullName)' (permissions check failed)"
        }
    }
    $manifestPath = Join-Path $StageDir "bundle-manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "staged release bundle missing bundle-manifest.json (manifest check failed)"
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ([int]$manifest.schema_version -ne 1) {
        throw "unsupported bundle-manifest.json schema_version $($manifest.schema_version)"
    }
    if ($manifest.target -ne "windows-x64" -or $manifest.os -ne "windows" -or $manifest.arch -ne "x64") {
        throw "bundle target '$($manifest.target)' does not match expected windows-x64"
    }
    $gotVer = ([string]$manifest.patmat_version).Trim().TrimStart("v")
    if ($gotVer -ne $ExpectedVersion) {
        throw "bundle version '$gotVer' does not match expected version '$ExpectedVersion'"
    }
    $declared = @{}
    foreach ($entry in $manifest.files) {
        $rel = [string]$entry.path
        if ([string]::IsNullOrWhiteSpace($rel) -or $rel.StartsWith("/") -or $rel.Contains("\") -or $rel -match '(^|/)\.\.(/|$)') {
            throw "unsafe relative path '$rel' in bundle-manifest.json"
        }
        $declared[$rel] = $true
        $full = Join-Path $StageDir ($rel -replace "/", [System.IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "manifested file missing: $rel"
        }
        $fi = Get-Item -LiteralPath $full
        if ([int64]$fi.Length -ne [int64]$entry.size_bytes) {
            throw "size mismatch for '$rel': expected $($entry.size_bytes), got $($fi.Length)"
        }
        $sha = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sha -ne ([string]$entry.sha256).ToLowerInvariant()) {
            throw "SHA-256 mismatch for '$rel'"
        }
    }
    # Reject unmanifested files
    $stagePrefix = ([System.IO.Path]::GetFullPath($StageDir)).TrimEnd("\", "/")
    foreach ($f in Get-ChildItem -LiteralPath $StageDir -Recurse -File -Force) {
        $rel = $f.FullName.Substring($stagePrefix.Length).TrimStart("\", "/") -replace "\\", "/"
        if ($rel -eq "bundle-manifest.json") { continue }
        if (-not $declared.ContainsKey($rel)) {
            throw "unmanifested file '$rel' present in staged bundle"
        }
    }
    # Launcher & PE32+ x86-64 architecture checks BEFORE executing staged binary.
    $launcherPath = Join-Path $StageDir "bin\patmat.cmd"
    if (-not (Test-Path -LiteralPath $launcherPath -PathType Leaf)) {
        throw "staged bundle missing launcher bin/patmat.cmd"
    }
    $launcherRaw = Get-Content -LiteralPath $launcherPath -Raw
    if (-not $launcherRaw.Contains("patmat-rs.exe") -or -not $launcherRaw.Contains("patmat-capability: zero-write-dry-run-v1")) {
        throw "staged Windows launcher bin/patmat.cmd missing required patmat-rs.exe or capability marker"
    }
    $exePath = Join-Path $StageDir "bin\patmat-rs.exe"
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        throw "staged bundle missing bin/patmat-rs.exe"
    }
    Assert-StagedPe64X86_64 -ExePath $exePath
}

function Ensure-UserPathContains {
    param([string]$BinDir)
    if ($SkipPathUpdate) { return }
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($null -eq $current) { $current = "" }
    $parts = @($current -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $normBin = $BinDir.TrimEnd("\").ToLowerInvariant()
    foreach ($p in $parts) {
        if ($p.TrimEnd("\").ToLowerInvariant() -eq $normBin) {
            return
        }
    }
    $updated = if ($parts.Count -eq 0) { $BinDir } else { ($parts + $BinDir) -join ";" }
    [Environment]::SetEnvironmentVariable("Path", $updated, "User")
    if (-not (($env:PATH -split ";") -contains $BinDir)) {
        $env:PATH = "$BinDir;$env:PATH"
    }
}

$ForwardArgs = @("install")
if ($NoLoginAutostart) { $ForwardArgs += "--no-login-autostart" }
if ($PauseOldQueue)    { $ForwardArgs += "--pause-old-queue" }
if ($Json)             { $ForwardArgs += "--json" }
foreach ($client in $Desktop) {
    if (-not [string]::IsNullOrWhiteSpace($client)) {
        $ForwardArgs += @("--desktop", $client.Trim())
    }
}

$AppDataDir = if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) { $env:APPDATA } else { Join-Path $UserHome "AppData\Roaming" }
$LocalAppDataDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { Join-Path $UserHome "AppData\Local" }
$StartupUnitPath = Join-Path $AppDataDir "Microsoft\Windows\Start Menu\Programs\Startup\patmat-daemon.cmd"
$ManifestOutPath = Join-Path $LocalAppDataDir "patmat\state\install-manifest.json"

# =============================================================================
# Prebuilt Release Bundle Path (default one-command Windows x64 install)
# =============================================================================
if ($EffectiveMethod -eq "release") {
    try {
        $ResolvedTarget = Resolve-TargetPlatform
    } catch {
        Write-InstallError -Message $_.Exception.Message
        exit 1
    }

    $RelVer = Resolve-ReleaseVersion
    $ArchiveName = "patmat-$RelVer-$ResolvedTarget.zip"
    $ReleaseBase = if (-not [string]::IsNullOrWhiteSpace($RelBaseEnv)) {
        $RelBaseEnv.TrimEnd("/", "\")
    } elseif (-not [string]::IsNullOrWhiteSpace($RelVerEnv) -or -not [string]::IsNullOrWhiteSpace($PinnedRef)) {
        $RepoUrl.TrimEnd("/") + "/releases/download/v$RelVer"
    } else {
        $RepoUrl.TrimEnd("/") + "/releases/latest/download"
    }
    $ArchiveUrl = "$ReleaseBase/$ArchiveName"
    $ChecksumsUrl = "$ReleaseBase/SHA256SUMS"

    if ($EffectiveDryRun) {
        $autostartBool = -not [bool]$NoLoginAutostart
        if ($Json) {
            $preview = [ordered]@{
                ok   = $true
                data = [ordered]@{
                    mode                = "install"
                    install_method      = "release"
                    dry_run             = $true
                    preview_level       = "basic"
                    patmat_version      = $RelVer
                    target              = $ResolvedTarget
                    repo_root           = $Dir
                    release_url         = $ArchiveUrl
                    checksums_url       = $ChecksumsUrl
                    verification_checks = @("version", "architecture", "launcher", "manifest", "permissions", "integrity")
                    service_plan        = [ordered]@{
                        service_manager         = "windows_login_item"
                        include_service         = $true
                        login_autostart_enabled = $autostartBool
                        unit_path               = $StartupUnitPath
                        manual_stop_exit_code   = 0
                        restart_on_failure_only = $true
                    }
                    desktop_clients     = @("antigravity-desktop", "codex-desktop", "deepseek-desktop", "claude-desktop")
                    pause_old_queue     = [bool]$PauseOldQueue
                    skip_path_update    = [bool]$SkipPathUpdate
                    source_fallback     = "install.ps1 -FromSource (supports PATMAT_REF)"
                    items               = @(
                        [ordered]@{
                            id        = "release:download"
                            kind      = "release_bundle"
                            component = "release"
                            action    = "download_and_verify"
                            path      = $Dir
                            target    = $ArchiveUrl
                            summary   = "would download $ArchiveUrl + SHA256SUMS into temp staging and verify version, PE32+ x64 architecture, launcher, manifest, permissions, and integrity before replacing $Dir"
                        },
                        [ordered]@{
                            id        = "service:windows_login_item"
                            kind      = "service"
                            component = "service"
                            action    = $(if ($autostartBool) { "install_windows_login_item" } else { "install_windows_on_demand_only" })
                            path      = $StartupUnitPath
                            summary   = "register ownership-tagged per-user Windows login startup item"
                        },
                        [ordered]@{
                            id        = "manifest:install"
                            kind      = "manifest"
                            component = "manifest"
                            action    = "ensure"
                            path      = $ManifestOutPath
                            summary   = "record installation ownership manifest"
                        }
                    )
                    incomplete_checks   = @(
                        [ordered]@{ check = "release_download_skipped"; reason = "zero-download -DryRun preview skipped fetching release bundle and SHA256SUMS" },
                        [ordered]@{ check = "bundle_verification_skipped"; reason = "6-point bundle verification runs before replacement during real install" },
                        [ordered]@{ check = "live_service_checks"; reason = "live daemon checks skipped in -DryRun" }
                    )
                }
            }
            Write-Output ($preview | ConvertTo-Json -Depth 8)
        } else {
            Write-Host "install.ps1 -DryRun (install_method=release, preview_level=basic, zero writes & zero downloads performed):"
            Write-Host "  PATMAT_HOME   : $Dir"
            Write-Host "  target        : $ResolvedTarget"
            Write-Host "  version       : $RelVer"
            Write-Host "  release_url   : $ArchiveUrl"
            Write-Host "  checksums_url : $ChecksumsUrl"
            Write-Host "  pre-swap checks (6): version, architecture (PE32+ x86-64), launcher, manifest, permissions, integrity"
            Write-Host "  service plan  : windows_login_item ($StartupUnitPath); login_autostart=$autostartBool (manual stop pauses without relaunch)"
            Write-Host "  desktop plan  : claude-desktop (dedicated backup+merge), antigravity-desktop & codex-desktop (shared CLI isolation proof required), deepseek-desktop (in-app guidance only)"
            Write-Host "  source option : rerun with -FromSource (and optional PATMAT_REF=<tag|branch|sha>)"
        }
        exit 0
    }

    if (Test-Path -LiteralPath $Dir) {
        $dirItem = Get-Item -LiteralPath $Dir -Force
        if ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Write-InstallError -Message "Refusing symlink/reparse point install directory '$Dir' (existing target untouched). Set PATMAT_HOME or -InstallDir to a regular directory."
            exit 1
        }
        $isPatmatInstall = (Test-Path -LiteralPath (Join-Path $Dir "bundle-manifest.json") -PathType Leaf) `
            -or (Test-Path -LiteralPath (Join-Path $Dir "bin\patmat.cmd") -PathType Leaf) `
            -or (Test-Path -LiteralPath (Join-Path $Dir "SKILL.md") -PathType Leaf)
        if (-not (Test-Path -LiteralPath $Dir -PathType Container) -or -not $isPatmatInstall) {
            Write-InstallError -Message "$Dir exists and is not an existing pat-mat installation. Set PATMAT_HOME or -InstallDir to another location."
            exit 1
        }
    }

    $ParentDir = Split-Path -Parent $Dir
    if ([string]::IsNullOrWhiteSpace($ParentDir)) {
        $ParentDir = (Get-Location).Path
    }
    New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null

    # Stage inside PATMAT_HOME's parent directory (same filesystem/drive) so atomic swap and
    # rollback never cross volume boundaries.
    $StageRoot = Join-Path $ParentDir (".patmat-win-stage-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $StageRoot -Force | Out-Null
    $UpgradeDaemonWasRunning = $false
    try {
        $ArchivePath = Join-Path $StageRoot $ArchiveName
        $SumsPath = Join-Path $StageRoot "SHA256SUMS"
        $UnpackDir = Join-Path $StageRoot "unpacked"
        New-Item -ItemType Directory -Path $UnpackDir -Force | Out-Null

        Fetch-Artifact -Base $ReleaseBase -Name $ArchiveName -Dest $ArchivePath
        Fetch-Artifact -Base $ReleaseBase -Name "SHA256SUMS" -Dest $SumsPath
        Verify-ArchiveSha256Sums -SumsFile $SumsPath -ArchiveFile $ArchivePath -ArchiveName $ArchiveName
        Expand-ZipSafely -ZipPath $ArchivePath -DestDir $UnpackDir

        # Normalize unpacked root (flat or single wrapper directory)
        $StageDir = $UnpackDir
        if (-not (Test-Path -LiteralPath (Join-Path $StageDir "bundle-manifest.json") -PathType Leaf)) {
            $candidates = @(Get-ChildItem -LiteralPath $UnpackDir -Directory | Where-Object {
                -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                (Test-Path -LiteralPath (Join-Path $_.FullName "bundle-manifest.json") -PathType Leaf)
            })
            if ($candidates.Count -eq 1) {
                $StageDir = $candidates[0].FullName
            }
        }

        Assert-StagedBundlePreExecChecks -StageDir $StageDir -ExpectedVersion $RelVer

        $VerifierBin = ""
        if (-not [string]::IsNullOrWhiteSpace($env:PATMAT_BIN)) {
            if (-not (Test-Path -LiteralPath $env:PATMAT_BIN -PathType Leaf)) {
                throw "PATMAT_BIN ('$($env:PATMAT_BIN)') does not exist or is not a file (existing installation untouched)"
            }
            $VerifierBin = $env:PATMAT_BIN
        } elseif (Test-Path -LiteralPath (Join-Path $Dir "bin\patmat-rs.exe") -PathType Leaf) {
            $VerifierBin = Join-Path $Dir "bin\patmat-rs.exe"
        } elseif (Test-Path -LiteralPath (Join-Path $StageDir "bin\patmat-rs.exe") -PathType Leaf) {
            $VerifierBin = Join-Path $StageDir "bin\patmat-rs.exe"
        }
        if ([string]::IsNullOrWhiteSpace($VerifierBin)) {
            throw "no runnable patmat-rs.exe verifier available (existing installation untouched)"
        }

        & $VerifierBin install --verify-bundle $StageDir --target $ResolvedTarget --expected-version $RelVer --archive $ArchivePath --checksums $SumsPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "prebuilt Windows x64 release bundle failed 6-point verification (existing installation untouched)"
        }

        # Passively check whether daemon was running before upgrade; stop ONLY if running
        # (never wake a stopped daemon; preserves user config/cards/presets/history & independent agents).
        $ExistingBin = Join-Path $Dir "bin\patmat-rs.exe"
        if (Test-Path -LiteralPath $ExistingBin -PathType Leaf) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                & $ExistingBin daemon status 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    $UpgradeDaemonWasRunning = $true
                    & $ExistingBin daemon stop --reason restart-handoff 2>$null | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        & $ExistingBin daemon stop 2>$null | Out-Null
                    }
                }
            } catch {
                # Non-fatal if existing binary cannot be queried.
            } finally {
                $ErrorActionPreference = $prevEap
            }
        }

        $BackupDir = ""
        if (Test-Path -LiteralPath $Dir) {
            $BackupDir = Join-Path $ParentDir (".patmat-prev-" + [Guid]::NewGuid().ToString("N"))
            Move-Item -LiteralPath $Dir -Destination $BackupDir
        }
        try {
            Move-Item -LiteralPath $StageDir -Destination $Dir
        } catch {
            if (-not [string]::IsNullOrWhiteSpace($BackupDir) -and (Test-Path -LiteralPath $BackupDir)) {
                if (Test-Path -LiteralPath $Dir) {
                    Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue
                }
                Move-Item -LiteralPath $BackupDir -Destination $Dir -Force
            }
            throw "failed to swap verified bundle into $Dir (previous installation restored): $($_.Exception.Message)"
        }
        if (-not [string]::IsNullOrWhiteSpace($BackupDir) -and (Test-Path -LiteralPath $BackupDir)) {
            Remove-Item -LiteralPath $BackupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-InstallError -Message $_.Exception.Message
        exit 1
    } finally {
        if (Test-Path -LiteralPath $StageRoot) {
            Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Ensure-UserPathContains -BinDir (Join-Path $Dir "bin")
    $InstalledBin = Join-Path $Dir "bin\patmat-rs.exe"
    if (-not (Test-Path -LiteralPath $InstalledBin -PathType Leaf)) {
        Write-InstallError -Message "installed binary not found at $InstalledBin"
        exit 1
    }
    $HadPrevPatmatRef = Test-Path -LiteralPath "Env:PATMAT_REF"
    $PrevPatmatRef = if ($HadPrevPatmatRef) { $env:PATMAT_REF } else { $null }
    try {
        if (-not [string]::IsNullOrWhiteSpace($PinnedRef)) {
            $env:PATMAT_REF = $PinnedRef.Trim()
        } else {
            Remove-Item -LiteralPath "Env:PATMAT_REF" -ErrorAction SilentlyContinue
        }
        & $InstalledBin @ForwardArgs
        $InstallRc = $LASTEXITCODE
    } finally {
        if ($HadPrevPatmatRef) {
            $env:PATMAT_REF = $PrevPatmatRef
        } else {
            Remove-Item -LiteralPath "Env:PATMAT_REF" -ErrorAction SilentlyContinue
        }
    }
    if ($InstallRc -eq 0 -and $UpgradeDaemonWasRunning -and -not $PauseOldQueue -and (Test-Path -LiteralPath $InstalledBin -PathType Leaf)) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $InstalledBin daemon status 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) {
                & $InstalledBin daemon start 2>$null | Out-Null
            }
        } catch {
            # Non-fatal restart attempt; daemon remains auto-wakeable on demand.
        } finally {
            $ErrorActionPreference = $prevEap
        }
    }
    exit $InstallRc
}

# =============================================================================
# Source Installation Path (-FromSource / PATMAT_REF preserved)
# =============================================================================
if ($EffectiveDryRun) {
    if ($Json) {
        $doc = [ordered]@{
            ok   = $true
            data = [ordered]@{
                mode           = "install"
                install_method = "source"
                dry_run        = $true
                preview_level  = "basic"
                repo_root      = $Dir
                repo_url       = $RepoUrl
                pinned_ref     = $PinnedRef
                target         = "windows-x64"
                items          = @(
                    [ordered]@{
                        id        = "source:clone_or_update"
                        kind      = "git_repo"
                        component = "source"
                        action    = "sync_and_build"
                        path      = $Dir
                        target    = $RepoUrl
                        summary   = "would sync git source (PATMAT_REF='$PinnedRef') and run cargo build --release --locked"
                    }
                )
            }
        }
        Write-Output ($doc | ConvertTo-Json -Depth 6)
    } else {
        Write-Host "install.ps1 -DryRun (install_method=source, zero writes performed):"
        Write-Host "  PATMAT_HOME : $Dir"
        Write-Host "  PATMAT_REPO : $RepoUrl"
        Write-Host "  PATMAT_REF  : $(if ($PinnedRef) { $PinnedRef } else { '(default branch)' })"
        Write-Host "  build       : cargo build --release --locked --package patmat --bin patmat-rs"
    }
    exit 0
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-InstallError -Message "git is required for -FromSource installation." -NextStep "Install Git for Windows or install the prebuilt bundle without -FromSource."
    exit 1
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-InstallError -Message "Rust toolchain (cargo >= 1.85.0) is required for -FromSource installation." -NextStep "Install Rust via https://rustup.rs/ or install the prebuilt bundle without -FromSource."
    exit 1
}

function Switch-GitRefDetached {
    param([string]$RepoDir, [string]$TargetRef)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & git -C $RepoDir checkout --detach $TargetRef 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { return $true }
        & git -C $RepoDir checkout --detach "origin/$TargetRef" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

if (Test-Path -LiteralPath $Dir) {
    $srcDirItem = Get-Item -LiteralPath $Dir -Force
    if ($srcDirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Write-InstallError -Message "Refusing symlink/reparse point install directory '$Dir'. Set PATMAT_HOME or -InstallDir to a regular directory."
        exit 1
    }
}
if (Test-Path -LiteralPath (Join-Path $Dir ".git") -PathType Container) {
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef)) {
        & git -C $Dir fetch --tags origin
        if ($LASTEXITCODE -ne 0 -or -not (Switch-GitRefDetached -RepoDir $Dir -TargetRef $PinnedRef)) {
            Write-InstallError -Message "could not switch $Dir to PATMAT_REF='$PinnedRef' (local edits or unknown ref)." -NextStep "Resolve git state in $Dir or run '$Dir\bin\patmat.cmd install' directly."
            exit 1
        }
    } else {
        & git -C $Dir pull --ff-only
        if ($LASTEXITCODE -ne 0) {
            Write-InstallError -Message "could not fast-forward $Dir (local edits or detached HEAD)." -NextStep "Resolve git state in $Dir, pass -Ref <tag>, or run '$Dir\bin\patmat.cmd install' directly."
            exit 1
        }
    }
} elseif (Test-Path -LiteralPath $Dir) {
    Write-InstallError -Message "$Dir exists and is not a git checkout. Set PATMAT_HOME or -InstallDir to another location."
    exit 1
} else {
    & git clone $RepoUrl $Dir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef)) {
        if (-not (Switch-GitRefDetached -RepoDir $Dir -TargetRef $PinnedRef)) {
            Write-InstallError -Message "failed to checkout PATMAT_REF='$PinnedRef' in $Dir"
            exit 1
        }
    }
}

& cargo build --release --locked --manifest-path (Join-Path $Dir "Cargo.toml") --package patmat --bin patmat-rs
if ($LASTEXITCODE -ne 0) {
    Write-InstallError -Message "cargo build --release --locked failed in $Dir"
    exit 1
}

New-Item -ItemType Directory -Path (Join-Path $Dir "bin") -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Dir "target\release\patmat-rs.exe") -Destination (Join-Path $Dir "bin\patmat-rs.exe") -Force
Copy-Item -LiteralPath (Join-Path $Dir "scripts\patmat.cmd") -Destination (Join-Path $Dir "bin\patmat.cmd") -Force

Ensure-UserPathContains -BinDir (Join-Path $Dir "bin")
$BuiltBin = Join-Path $Dir "bin\patmat-rs.exe"
$HadPrevPatmatRef = Test-Path -LiteralPath "Env:PATMAT_REF"
$PrevPatmatRef = if ($HadPrevPatmatRef) { $env:PATMAT_REF } else { $null }
try {
    if (-not [string]::IsNullOrWhiteSpace($PinnedRef)) {
        $env:PATMAT_REF = $PinnedRef.Trim()
    } else {
        Remove-Item -LiteralPath "Env:PATMAT_REF" -ErrorAction SilentlyContinue
    }
    & $BuiltBin @ForwardArgs
    $SourceInstallRc = $LASTEXITCODE
} finally {
    if ($HadPrevPatmatRef) {
        $env:PATMAT_REF = $PrevPatmatRef
    } else {
        Remove-Item -LiteralPath "Env:PATMAT_REF" -ErrorAction SilentlyContinue
    }
}
exit $SourceInstallRc
