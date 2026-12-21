# CodeGuard — 1-Command Windows Prebuilt Installer (PowerShell)
# Usage:
#   irm https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.ps1 | iex
#
# Pin a specific version:
#   $env:CODEGUARD_VERSION = "v0.14.3"; irm https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = if ($env:CODEGUARD_REPO) { $env:CODEGUARD_REPO } else { "KirsiYin/code-guard" }
$Version = $env:CODEGUARD_VERSION
$InstallDir = if ($env:CODEGUARD_INSTALL_DIR) { $env:CODEGUARD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\codeguard\bin" }

$Target = "x86_64-pc-windows-msvc"
$ArchiveName = "codeguard-$Target.zip"

if ($Version) {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
}

$ArchiveUrl = "$BaseUrl/$ArchiveName"
$SumsUrl = "$BaseUrl/SHA256SUMS.txt"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("codeguard-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $ArchiveName
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "==> Downloading prebuilt binary: $ArchiveUrl"
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ArchivePath -UseBasicParsing

    try {
        Invoke-WebRequest -Uri $SumsUrl -OutFile $SumsPath -UseBasicParsing
        $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($ArchiveName))$" } | Select-Object -First 1
        if ($ExpectedLine) {
            $ExpectedHash = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
            $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($ActualHash -ne $ExpectedHash) {
                throw "SHA-256 mismatch for $ArchiveName! Expected: $ExpectedHash, Actual: $ActualHash"
            }
            Write-Host "==> Verified SHA-256 checksum ($ArchiveName)"
        } else {
            Write-Warning "Checksum entry for $ArchiveName not found in SHA256SUMS.txt; skipping verification."
        }
    } catch {
        if ($_.Exception.Message -like "SHA-256 mismatch*") { throw }
        Write-Warning "Could not verify SHA256SUMS.txt: $($_.Exception.Message)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $DestBin = Join-Path $InstallDir "codeguard.exe"
    Copy-Item (Join-Path $TmpDir "codeguard.exe") $DestBin -Force

    # Add to User PATH if missing (normalize trailing slashes and drop empty entries)
    $NormInstallDir = $InstallDir.Trim().TrimEnd("\")
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = @()
    if ($UserPath) {
        $PathEntries = @($UserPath -split ";" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    }
    $NormalizedEntries = @($PathEntries | ForEach-Object { $_.TrimEnd("\").ToLowerInvariant() })
    if ($NormalizedEntries -notcontains $NormInstallDir.ToLowerInvariant()) {
        $NewUserPath = (@($PathEntries) + @($NormInstallDir)) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$NormInstallDir;$env:Path"
        Write-Host "==> Added $NormInstallDir to your User PATH (restart terminal/IDE to pick it up)"
    }

    $VerOut = & $DestBin --version
    Write-Host "==> Installed: $DestBin ($VerOut)"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
