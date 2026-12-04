<#
.SYNOPSIS
    Package ModerPlus as a portable zip + SHA-256 checksums (for GitHub Releases).

.DESCRIPTION
    Run AFTER `wails build` (portable) or `wails build -nsis` (installer).
    Portable artifact: build\bin\ModerPlus.exe -> dist\ModerPlus-windows-amd64-portable.zip
    Installer artifact (if present): build\bin\*-installer.exe -> dist\ (+ .sha256)

.PARAMETER Root  Repo root. Defaults to parent of this script.
.PARAMETER Out   Output dir. Defaults to <Root>\dist.
#>
[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$Out = ''
)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path } }
if (-not $Out)  { $Out  = Join-Path $Root 'dist' }
New-Item -ItemType Directory -Force -Path $Out | Out-Null

$binDir = Join-Path $Root 'build\bin'
if (-not (Test-Path -LiteralPath $binDir)) { throw "No build output at $binDir. Run 'wails build' first." }

# --- portable single-file app -------------------------------------------------
$portableExe = Join-Path $binDir 'ModerPlus.exe'
if (Test-Path -LiteralPath $portableExe) {
    $stage = Join-Path $env:TEMP ('moderplus_pkg_' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item $portableExe $stage -Force
    foreach ($f in @('README.md','LICENSE')) {
        $src = Join-Path $Root $f
        if (Test-Path -LiteralPath $src) { Copy-Item $src $stage -Force }
    }
    $zip = Join-Path $Out 'ModerPlus-windows-amd64-portable.zip'
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    Remove-Item -LiteralPath $stage -Recurse -Force
    Write-Output "portable: $zip"
}

# --- NSIS installer (if `wails build -nsis` produced one) ---------------------
Get-ChildItem $binDir -Filter '*-installer.exe' -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item $_.FullName $Out -Force
    Write-Output "installer: $(Join-Path $Out $_.Name)"
}

# --- checksums ----------------------------------------------------------------
Get-ChildItem $Out -File | Where-Object { $_.Extension -notin '.sha256', '.txt' } | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($_.Name)" | Out-File -FilePath ($_.FullName + '.sha256') -Encoding ascii -NoNewline
}

Write-Output "`n=== dist ==="
Get-ChildItem $Out -File | Select-Object Name, Length | Format-Table -AutoSize | Out-String
