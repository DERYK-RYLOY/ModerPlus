<#
.SYNOPSIS
    Generate professional-grade installer + app assets from the three brand images.

.DESCRIPTION
    Reproducible, no external tools required (Windows System.Drawing).
    Sources (committed under assets/images):
      - assets/images/modplus_appicon.png   (square app-icon cutout)   -> app icon / installer icon
      - assets/images/modplus_logo.png      (square logo cutout)       -> header / welcome artwork
      - assets/images/moderplus_banner.jpg  (wide banner)              -> welcome/header banner

    Outputs (assets/installer):
      - icon.ico          256x256 installer + uninstaller icon (from app icon)
      - appicon-512.png   512x512 app icon (transparent)
      - header.bmp        150x57  NSIS MUI header bitmap (24-bit BMP, padded)
      - welcome.bmp       164x314 NSIS MUI welcome/finish left bitmap (24-bit BMP, padded)

    NOTE: this script produces mechanical conversions; it does NOT verify visual
    quality. Review outputs before shipping a public release.

.PARAMETER Root
    Repo root. Defaults to the parent of this script's folder.
#>
[CmdletBinding()]
param(
    [string]$Root = ''
)

$ErrorActionPreference = 'Stop'
if (-not $Root) {
    $Root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
}
Add-Type -AssemblyName System.Drawing

$images = Join-Path $Root 'assets\images'
$out    = Join-Path $Root 'assets\installer'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$iconSrc   = Join-Path $images 'modplus_appicon.png'
$logoSrc   = Join-Path $images 'modplus_logo.png'
$bannerSrc = Join-Path $images 'moderplus_banner.jpg'

foreach ($p in @($iconSrc, $logoSrc, $bannerSrc)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing source image: $p" }
}

function Set-Smooth([System.Drawing.Graphics]$g) {
    $g.InterpolationMode  = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
}

function Convert-ToBmp {
    param([string]$Src, [string]$Out, [int]$W, [int]$H, [System.Drawing.Color]$Bg = [System.Drawing.Color]::White)
    $img = [System.Drawing.Image]::FromFile($Src)
    try {
        $bmp = New-Object System.Drawing.Bitmap($W, $H, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
        try {
            $g = [System.Drawing.Graphics]::FromImage($bmp); Set-Smooth $g
            try {
                $g.Clear($Bg)
                # aspect-fit + center pad
                $scale = [Math]::Min($W / $img.Width, $H / $img.Height)
                $dw = [int][Math]::Round($img.Width * $scale); $dh = [int][Math]::Round($img.Height * $scale)
                $dx = [int](($W - $dw) / 2); $dy = [int](($H - $dh) / 2)
                $g.DrawImage($img, $dx, $dy, $dw, $dh)
                $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Bmp)
            } finally { $g.Dispose() }
        } finally { $bmp.Dispose() }
    } finally { $img.Dispose() }
}

function Convert-ToPng {
    param([string]$Src, [string]$Out, [int]$W, [int]$H)
    $img = [System.Drawing.Image]::FromFile($Src)
    try {
        $bmp = New-Object System.Drawing.Bitmap($W, $H, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        try {
            $g = [System.Drawing.Graphics]::FromImage($bmp); Set-Smooth $g
            try { $g.Clear([System.Drawing.Color]::Transparent); $g.DrawImage($img, 0, 0, $W, $H); $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png) }
            finally { $g.Dispose() }
        } finally { $bmp.Dispose() }
    } finally { $img.Dispose() }
}

function Convert-ToIco {
    param([string]$Src, [string]$Out, [int]$Size = 256)
    $img = [System.Drawing.Image]::FromFile($Src)
    try {
        $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        try {
            $g = [System.Drawing.Graphics]::FromImage($bmp); Set-Smooth $g
            try { $g.Clear([System.Drawing.Color]::Transparent); $g.DrawImage($img, 0, 0, $Size, $Size) } finally { $g.Dispose() }
            $hIcon = $bmp.GetHicon()
            try {
                $icon = [System.Drawing.Icon]::FromHandle($hIcon)
                try {
                    $fs = New-Object System.IO.FileStream($Out, [System.IO.FileMode]::Create)
                    try { $icon.Save($fs) } finally { $fs.Close(); $fs.Dispose() }
                } finally { $icon.Dispose() }
            } finally { }
        } finally { $bmp.Dispose() }
    } finally { $img.Dispose() }
}

# 1) installer + app icon
Convert-ToIco   -Src $iconSrc -Out (Join-Path $out 'icon.ico') -Size 256
Convert-ToPng   -Src $iconSrc -Out (Join-Path $out 'appicon-512.png') -W 512 -H 512

# 2) NSIS MUI artwork (24-bit BMP)
Convert-ToBmp   -Src $logoSrc   -Out (Join-Path $out 'header.bmp')   -W 150 -H 57  -Bg ([System.Drawing.Color]::White)
Convert-ToBmp   -Src $bannerSrc -Out (Join-Path $out 'welcome.bmp')  -W 164 -H 314 -Bg ([System.Drawing.Color]::White)

Write-Output "Installer assets written to $out"
Get-ChildItem $out | Select-Object Name, Length | Format-Table -AutoSize | Out-String
