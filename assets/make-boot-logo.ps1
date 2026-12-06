# Renders the UEFI boot logo (the VirtualCraft cube and the name on black) as 24-bit BMP:
#
#   .\assets\make-boot-logo.ps1
#
#   boot-logo.bmp    193x58 like the TianoCore logo of OVMF (the image slot in LogoDxe holds 11194 pixels)
#
# OVMF treats the image as opaque, hence the black background (the screen is black). Put it into the
# firmware with tools\ovmf-logo, see firmware\README.md.

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$W = 193; $H = 58; $k = 8
$accent = 0x4C, 0x8D, 0xF6
function Get-Color([double]$f, [int[]]$rgb) {
    [System.Drawing.Color]::FromArgb(255, [int][Math]::Round($rgb[0] * $f), [int][Math]::Round($rgb[1] * $f), [int][Math]::Round($rgb[2] * $f))
}

$bmp = New-Object System.Drawing.Bitmap ($W * $k), ($H * $k)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'
$g.TextRenderingHint = 'AntiAlias'
$g.Clear([System.Drawing.Color]::Black)

# Cube (same geometry as the title bar logo); shades are the accent dimmed towards black.
$r = 25 * $k; $cx = 26 * $k; $cy = ($H / 2) * $k
function P([double]$x, [double]$y) { New-Object System.Drawing.PointF ([single]($cx + $x)), ([single]($cy + $y)) }
$pTop = P 0 (-$r); $pBottom = P 0 $r
$ul = P (-$r * 0.87) (-$r * 0.5); $ur = P ($r * 0.87) (-$r * 0.5)
$ll = P (-$r * 0.87) ($r * 0.5); $lr = P ($r * 0.87) ($r * 0.5)
$c = P 0 0
$g.FillPolygon((New-Object System.Drawing.SolidBrush (Get-Color 0.45 $accent)), [System.Drawing.PointF[]]@($pTop, $ur, $lr, $pBottom, $ll, $ul))
$g.FillPolygon((New-Object System.Drawing.SolidBrush (Get-Color 0.7 $accent)), [System.Drawing.PointF[]]@($ul, $c, $pBottom, $ll))
$g.FillPolygon((New-Object System.Drawing.SolidBrush (Get-Color 1.0 $accent)), [System.Drawing.PointF[]]@($pTop, $ur, $c, $ul))

# "Virtual" in light gray, "Craft" in the accent color, fitted into the space right of the cube.
$fmt = [System.Drawing.StringFormat]::GenericTypographic
$fmt.FormatFlags = $fmt.FormatFlags -bor [System.Drawing.StringFormatFlags]::MeasureTrailingSpaces
$avail = ($W - 56 - 3) * $k
$size = 40.0 * $k
do {
    $font = New-Object System.Drawing.Font 'Segoe UI Semibold', ([single]$size), ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Pixel)
    $w1 = $g.MeasureString('Virtual', $font, 10000, $fmt).Width
    $w2 = $g.MeasureString('Craft', $font, 10000, $fmt).Width
    $size -= 2
} while (($w1 + $w2) -gt $avail -and $size -gt 8 * $k)
$th = $font.GetHeight($g)
$ty = ($H * $k - $th) / 2
$tx = 56 * $k
$g.DrawString('Virtual', $font, (New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 0xE6, 0xE8, 0xEC))), [single]$tx, [single]$ty, $fmt)
$g.DrawString('Craft', $font, (New-Object System.Drawing.SolidBrush (Get-Color 1.0 $accent)), [single]($tx + $w1), [single]$ty, $fmt)
$g.Dispose()

$out = New-Object System.Drawing.Bitmap $W, $H, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
$g = [System.Drawing.Graphics]::FromImage($out)
$g.InterpolationMode = 'HighQualityBicubic'
$g.PixelOffsetMode = 'HighQuality'
$g.Clear([System.Drawing.Color]::Black)
$g.DrawImage($bmp, 0, 0, $W, $H)
$g.Dispose(); $bmp.Dispose()
$path = Join-Path $PSScriptRoot 'boot-logo.bmp'
$out.Save($path, [System.Drawing.Imaging.ImageFormat]::Bmp)
$out.Dispose()
Write-Host "wrote $path ($W x $H)"
