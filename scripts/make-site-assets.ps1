<#
.SYNOPSIS
    Build the static showcase assets from the repository brand sources.

.DESCRIPTION
    Copies the workbench screenshot into site/assets and composes a 1200x630
    Open Graph image with the app icon, product name and a short capability
    line. Uses Windows System.Drawing only; no external tools.

.PARAMETER Root
    Repository root. Defaults to the parent of this script's folder.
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

$sourceIcon = Join-Path $Root 'assets\images\modplus_appicon.png'
$sourceShot = Join-Path $Root 'assets\images\workbench-overview.png'
$siteAssets = Join-Path $Root 'site\assets'
New-Item -ItemType Directory -Force -Path $siteAssets | Out-Null

if (-not (Test-Path -LiteralPath $sourceIcon)) { throw "Missing app icon: $sourceIcon" }
if (-not (Test-Path -LiteralPath $sourceShot)) { throw "Missing workbench screenshot: $sourceShot" }

Copy-Item -LiteralPath $sourceShot -Destination (Join-Path $siteAssets 'workbench-overview.png') -Force
Write-Output "copied: site\assets\workbench-overview.png"

# Keep the web icon small: the source brand image is intentionally high-resolution.
$webIcon = Join-Path $siteAssets 'modplus_appicon.png'
$iconSource = [System.Drawing.Image]::FromFile($sourceIcon)
try {
    $iconBmp = New-Object System.Drawing.Bitmap(256, 256, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $iconGraphics = [System.Drawing.Graphics]::FromImage($iconBmp)
        try {
            $iconGraphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
            $iconGraphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $iconGraphics.Clear([System.Drawing.Color]::Transparent)
            $iconGraphics.DrawImage($iconSource, 0, 0, 256, 256)
        } finally { $iconGraphics.Dispose() }
        $iconBmp.Save($webIcon, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally { $iconBmp.Dispose() }
} finally { $iconSource.Dispose() }
Write-Output "wrote: site\assets\modplus_appicon.png (256x256)"

function New-RoundedPath {
    param([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $R * 2
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

$width = 1200
$height = 630
$bmp = New-Object System.Drawing.Bitmap($width, $height, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
try {
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit

        $bgRect = New-Object System.Drawing.Rectangle(0, 0, $width, $height)
        $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            $bgRect,
            [System.Drawing.Color]::FromArgb(255, 7, 11, 18),
            [System.Drawing.Color]::FromArgb(255, 13, 23, 40),
            28.0
        )
        try { $g.FillRectangle($bgBrush, $bgRect) } finally { $bgBrush.Dispose() }

        # Soft accent glows.
        $glow1 = New-Object System.Drawing.Drawing2D.GraphicsPath
        $glow1.AddEllipse(560, -260, 900, 720)
        $glowBrush1 = New-Object System.Drawing.Drawing2D.PathGradientBrush($glow1)
        $glowBrush1.CenterColor = [System.Drawing.Color]::FromArgb(75, 34, 211, 238)
        $glowBrush1.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 34, 211, 238))
        try { $g.FillPath($glowBrush1, $glow1) } finally { $glowBrush1.Dispose(); $glow1.Dispose() }

        $glow2 = New-Object System.Drawing.Drawing2D.GraphicsPath
        $glow2.AddEllipse(-280, 250, 820, 620)
        $glowBrush2 = New-Object System.Drawing.Drawing2D.PathGradientBrush($glow2)
        $glowBrush2.CenterColor = [System.Drawing.Color]::FromArgb(44, 91, 140, 255)
        $glowBrush2.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 91, 140, 255))
        try { $g.FillPath($glowBrush2, $glow2) } finally { $glowBrush2.Dispose(); $glow2.Dispose() }

        # Subtle grid.
        $gridPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(13, 255, 255, 255), 1)
        try {
            for ($x = 0; $x -le $width; $x += 48) { $g.DrawLine($gridPen, $x, 0, $x, $height) }
            for ($y = 0; $y -le $height; $y += 48) { $g.DrawLine($gridPen, 0, $y, $width, $y) }
        } finally { $gridPen.Dispose() }

        # App icon with a glass card behind it.
        $iconCard = New-RoundedPath -X 76 -Y 188 -W 248 -H 248 -R 34
        $cardBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(118, 18, 28, 43))
        $cardPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(56, 255, 255, 255), 2)
        try { $g.FillPath($cardBrush, $iconCard); $g.DrawPath($cardPen, $iconCard) } finally { $cardBrush.Dispose(); $cardPen.Dispose(); $iconCard.Dispose() }

        $icon = [System.Drawing.Image]::FromFile($sourceIcon)
        try { $g.DrawImage($icon, 100, 212, 200, 200) } finally { $icon.Dispose() }

        # Title and subtitle.
        $titleFont = New-Object System.Drawing.Font('Segoe UI Semibold', 66, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        $subtitleFont = New-Object System.Drawing.Font('Segoe UI', 25, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
        $chipFont = New-Object System.Drawing.Font('Segoe UI Semibold', 17, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        $smallFont = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
        try {
            $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 237, 243, 251))
            $muted = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 154, 169, 191))
            $cyan = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 34, 211, 238))
            try {
                $g.DrawString('ModerPlus', $titleFont, $white, 360, 206)
                $g.DrawString('Windows PE workbench + embedded MCP bridge', $subtitleFont, $muted, 366, 305)

                $chips = @(
                    @{ Text = '80 MCP tools'; Color = [System.Drawing.Color]::FromArgb(34, 211, 238) },
                    @{ Text = 'Reversible writes'; Color = [System.Drawing.Color]::FromArgb(52, 211, 153) },
                    @{ Text = 'Localhost only'; Color = [System.Drawing.Color]::FromArgb(139, 92, 246) }
                )
                $x = 366
                foreach ($chip in $chips) {
                    $size = $g.MeasureString($chip.Text, $chipFont)
                    $w = [float]($size.Width + 30)
                    $h = 38.0
                    $path = New-RoundedPath -X $x -Y 376 -W $w -H $h -R 19
                    $fill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(22, $chip.Color.R, $chip.Color.G, $chip.Color.B))
                    $stroke = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(75, $chip.Color.R, $chip.Color.G, $chip.Color.B), 1)
                    $textBrush = New-Object System.Drawing.SolidBrush($chip.Color)
                    try {
                        $g.FillPath($fill, $path)
                        $g.DrawPath($stroke, $path)
                        $g.DrawString($chip.Text, $chipFont, $textBrush, $x + 15, 384)
                    } finally {
                        $fill.Dispose(); $stroke.Dispose(); $textBrush.Dispose(); $path.Dispose()
                    }
                    $x += $w + 12
                }

                $g.DrawString('Apache-2.0  |  github.com/DERYK-RYLOY/ModerPlus', $smallFont, $muted, 366, 468)
            } finally { $white.Dispose(); $muted.Dispose(); $cyan.Dispose() }
        } finally { $titleFont.Dispose(); $subtitleFont.Dispose(); $chipFont.Dispose(); $smallFont.Dispose() }

        # Thin border.
        $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(34, 255, 255, 255), 2)
        try { $g.DrawRectangle($borderPen, 1, 1, $width - 2, $height - 2) } finally { $borderPen.Dispose() }

        $out = Join-Path $siteAssets 'og-image.jpg'
        $codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }
        $params = New-Object System.Drawing.Imaging.EncoderParameters(1)
        $params.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality, 92L)
        try { $bmp.Save($out, $codec, $params) } finally { $params.Dispose() }
        Write-Output "wrote: site\assets\og-image.jpg"
    } finally { $g.Dispose() }
} finally { $bmp.Dispose() }
