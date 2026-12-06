<#
.SYNOPSIS
    Extract a release section from CHANGELOG.md.

.DESCRIPTION
    Reads the heading "## [<version>] - <date>" and everything up to the next
    version heading, then writes a release-ready Markdown file with a product
    title and a link back to the full changelog.

.PARAMETER Version
    Version to extract, with or without a leading "v" (for example 0.3.0).

.PARAMETER Changelog
    Path to CHANGELOG.md. Defaults to CHANGELOG.md in the repository root.

.PARAMETER OutFile
    Output path. Defaults to release-notes.md in the repository root.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\release-notes.ps1 -Version 0.3.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [string]$Changelog = '',

    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'

$root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
if (-not $Changelog) { $Changelog = Join-Path $root 'CHANGELOG.md' }
if (-not $OutFile) { $OutFile = Join-Path $root 'release-notes.md' }

if (-not (Test-Path -LiteralPath $Changelog)) {
    throw "Changelog not found: $Changelog"
}

$version = $Version.Trim()
if ($version.StartsWith('v') -or $version.StartsWith('V')) {
    $version = $version.Substring(1)
}

$text = Get-Content -LiteralPath $Changelog -Raw
$escaped = [regex]::Escape($version)
$pattern = "(?ms)^## \[$escaped\][^\r\n]*\r?\n(.*?)(?=^## \[|\z)"
$match = [regex]::Match($text, $pattern)
if (-not $match.Success) {
    throw "No CHANGELOG.md section found for version $version"
}

$body = $match.Groups[1].Value.Trim()
$notes = @(
    "## ModerPlus v$version",
    '',
    $body,
    '',
    '---',
    '',
    "Full changelog: https://github.com/DERYK-RYLOY/ModerPlus/blob/main/CHANGELOG.md",
    '',
    'The NSIS installer, portable zip and SHA-256 checksums are attached below.'
) -join "`n"

$notes | Out-File -LiteralPath $OutFile -Encoding utf8 -NoNewline
Write-Output "release notes: $OutFile"
