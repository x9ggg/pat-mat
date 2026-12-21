#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Packages and 6-point verifies a standalone Windows x64 (x86_64-pc-windows-msvc) pat&mat release bundle.
.DESCRIPTION
  Produces:
    - <OutDir>\patmat-<Version>-windows-x64.zip
    - <OutDir>\SHA256SUMS
  Embeds `bundle-manifest.json` and runs `patmat-rs.exe install --verify-bundle` to verify all 6
  mandatory dimensions (version, PE32+ x86-64 architecture, launcher, manifest, permissions, integrity).
#>
[CmdletBinding()]
param(
    [string]$Version = "0.2.0",
    [string]$BinaryPath = "",
    [string]$OutDir = "dist",
    [string]$GitCommit = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$NormVersion = $Version.Trim().TrimStart("v")
if ([string]::IsNullOrWhiteSpace($NormVersion)) {
    throw "Version must not be empty."
}

if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    $candidates = @(
        (Join-Path $RepoRoot "target\x86_64-pc-windows-msvc\release\patmat-rs.exe"),
        (Join-Path $RepoRoot "target\release\patmat-rs.exe")
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $BinaryPath = $cand
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($BinaryPath) -or -not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "Compiled Windows binary patmat-rs.exe not found. Build with: cargo build --release --locked --target x86_64-pc-windows-msvc --package patmat --bin patmat-rs"
}
$BinaryItem = Get-Item -LiteralPath $BinaryPath
if ($BinaryItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw "Refusing reparse point / symlink binary: $BinaryPath"
}

function Assert-Pe64X86_64 {
    param([string]$Path)
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $buf = New-Object byte[] 4096
        $n = $fs.Read($buf, 0, $buf.Length)
    } finally {
        $fs.Dispose()
    }
    if ($n -lt 0x40 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) {
        throw "Binary '$Path' does not begin with a valid DOS MZ header."
    }
    $peOff = [BitConverter]::ToUInt32($buf, 0x3C)
    if ($peOff + 6 -gt $n) {
        throw "Binary '$Path' has a truncated PE header (e_lfanew=$peOff)."
    }
    if ($buf[$peOff] -ne 0x50 -or $buf[$peOff + 1] -ne 0x45 -or $buf[$peOff + 2] -ne 0 -or $buf[$peOff + 3] -ne 0) {
        throw "Binary '$Path' has an invalid PE signature."
    }
    $machine = [BitConverter]::ToUInt16($buf, $peOff + 4)
    if ($machine -ne 0x8664) {
        throw ("Binary '{0}' PE machine is 0x{1:x4}; expected x86-64 (0x8664)." -f $Path, $machine)
    }
}

Assert-Pe64X86_64 -Path $BinaryPath

if ([string]::IsNullOrWhiteSpace($GitCommit)) {
    try {
        $rev = & git -C $RepoRoot rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($rev)) {
            $GitCommit = $rev.Trim()
        }
    } catch {
        $GitCommit = ""
    }
}

$OutFull = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
New-Item -ItemType Directory -Path $OutFull -Force | Out-Null

$BundleName = "patmat-$NormVersion-windows-x64"
$ArchiveName = "$BundleName.zip"
$ArchivePath = Join-Path $OutFull $ArchiveName
$SumsPath = Join-Path $OutFull "SHA256SUMS"

$StageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("patmat-pkg-" + [Guid]::NewGuid().ToString("N"))
$BundleDir = Join-Path $StageRoot $BundleName
New-Item -ItemType Directory -Path (Join-Path $BundleDir "bin") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $BundleDir "mods\patmat") -Force | Out-Null

try {
    $PayloadSpec = @(
        @{ Src = $BinaryPath;                                        Rel = "bin/patmat-rs.exe";     Mode = "0755"; Exec = $true },
        @{ Src = (Join-Path $RepoRoot "scripts\patmat.cmd");         Rel = "bin/patmat.cmd";        Mode = "0755"; Exec = $true },
        @{ Src = (Join-Path $RepoRoot "SKILL.md");                   Rel = "SKILL.md";              Mode = "0644"; Exec = $false },
        @{ Src = (Join-Path $RepoRoot "mods\patmat\main.js");        Rel = "mods/patmat/main.js";   Mode = "0644"; Exec = $false },
        @{ Src = (Join-Path $RepoRoot "mods\patmat\mod.json");       Rel = "mods/patmat/mod.json";  Mode = "0644"; Exec = $false }
    )

    $ManifestFiles = @()
    foreach ($item in $PayloadSpec) {
        if (-not (Test-Path -LiteralPath $item.Src -PathType Leaf)) {
            throw "Required bundle source file missing: $($item.Src)"
        }
        $dst = Join-Path $BundleDir ($item.Rel -replace "/", "\")
        Copy-Item -LiteralPath $item.Src -Destination $dst -Force
        $fi = Get-Item -LiteralPath $dst
        $sha = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
        $ManifestFiles += [ordered]@{
            path       = $item.Rel
            sha256     = $sha
            size_bytes = [int64]$fi.Length
            mode       = $item.Mode
            executable = [bool]$item.Exec
            required   = $true
        }
    }

    $ManifestObj = [ordered]@{
        schema_version = 1
        patmat_version = $NormVersion
        target         = "windows-x64"
        os             = "windows"
        arch           = "x64"
        launcher_path  = "bin/patmat.cmd"
        binary_path    = "bin/patmat-rs.exe"
        files          = $ManifestFiles
    }
    if (-not [string]::IsNullOrWhiteSpace($GitCommit)) {
        $ManifestObj["git_commit"] = $GitCommit
    }

    $ManifestJson = ($ManifestObj | ConvertTo-Json -Depth 6) + "`n"
    $ManifestPath = Join-Path $BundleDir "bundle-manifest.json"
    [System.IO.File]::WriteAllText($ManifestPath, $ManifestJson, [System.Text.UTF8Encoding]::new($false))

    if (Test-Path -LiteralPath $ArchivePath) {
        Remove-Item -LiteralPath $ArchivePath -Force
    }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($ArchivePath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $allRelPaths = @("bundle-manifest.json") + ($PayloadSpec | ForEach-Object { $_.Rel })
        foreach ($rel in $allRelPaths) {
            $full = Join-Path $BundleDir ($rel -replace "/", "\")
            $entryName = "$BundleName/$rel"
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $full,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }

    $ArchiveSha = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $SumLine = "$ArchiveSha  $ArchiveName`n"
    [System.IO.File]::WriteAllText($SumsPath, $SumLine, [System.Text.UTF8Encoding]::new($false))

    Write-Host "Verifying packaged Windows x64 bundle across all 6 checks..."
    & $BinaryPath install --verify-bundle $BundleDir --target windows-x64 --expected-version $NormVersion --archive $ArchivePath --checksums $SumsPath
    if ($LASTEXITCODE -ne 0) {
        throw "Bundle self-verification failed with exit code $LASTEXITCODE"
    }

    Write-Host "Packaged verified Windows x64 release bundle:"
    Write-Host "  archive : $ArchivePath"
    Write-Host "  sha256  : $ArchiveSha"
    Write-Host "  sums    : $SumsPath"
} finally {
    if (Test-Path -LiteralPath $StageRoot) {
        Remove-Item -LiteralPath $StageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
