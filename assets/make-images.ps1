# Renders the VirtualCraft mark (the cube from apps\virtualcraft\src\chrome.rs,
# fn logo) into the program icon and the setup's wizard images:
#
#   .\assets\make-images.ps1
#
#   virtualcraft.ico           program icon (16-256 px), embedded by apps\*\build.rs
#   virtualcraft.png           256 px, window icon (apps\virtualcraft\src\main.rs)
#   setup-small-<scale>.png    cube at the top right of the wizard pages
#   setup-large-<scale>.png    banner of the welcome and finish pages
#
# Same geometry and colors as in the title bar: the side faces use the accent
# color dimmed over the title bar background, so the cube looks the same on any
# background.

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$accent = 0x4C, 0x8D, 0xF6
$titleBg = 0x17, 0x19, 0x1D
function Get-Color([int[]]$rgb) { [System.Drawing.Color]::FromArgb(255, $rgb[0], $rgb[1], $rgb[2]) }
function Get-Shade([double]$f) {
    Get-Color (0..2 | ForEach-Object { [int][Math]::Round($accent[$_] * $f + $titleBg[$_] * (1 - $f)) })
}
$top = Get-Shade 1.0
$left = Get-Shade 0.7
$right = Get-Shade 0.45

# Cube with center (cx, cy) and radius r (center to corner).
function Add-Cube($g, [double]$cx, [double]$cy, [double]$r) {
    function P([double]$x, [double]$y) { New-Object System.Drawing.PointF ([single]($cx + $x)), ([single]($cy + $y)) }
    $pTop = P 0 (-$r); $pBottom = P 0 $r
    $ul = P (-$r * 0.87) (-$r * 0.5); $ur = P ($r * 0.87) (-$r * 0.5)
    $ll = P (-$r * 0.87) ($r * 0.5); $lr = P ($r * 0.87) ($r * 0.5)
    $c = P 0 0
    # Whole hexagon in the darkest shade first, the other faces on top: no seams.
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $right), [System.Drawing.PointF[]]@($pTop, $ur, $lr, $pBottom, $ll, $ul))
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $left), [System.Drawing.PointF[]]@($ul, $c, $pBottom, $ll))
    $g.FillPolygon((New-Object System.Drawing.SolidBrush $top), [System.Drawing.PointF[]]@($pTop, $ur, $c, $ul))
}

# Draws at 8x with $draw (graphics, width, height), scales down smoothly; PNG bytes.
function New-Image([int]$w, [int]$h, [scriptblock]$draw) {
    $k = 8
    $bmp = New-Object System.Drawing.Bitmap ($w * $k), ($h * $k)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.TextRenderingHint = 'AntiAliasGridFit'
    $g.Clear([System.Drawing.Color]::Transparent)
    & $draw $g ($w * $k) ($h * $k)
    $g.Dispose()
    $out = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($out)
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($bmp, 0, 0, $w, $h)
    $g.Dispose(); $bmp.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $out.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $out.Dispose()
    , $ms.ToArray()
}

function New-Icon([int]$size) {
    New-Image $size $size { param($g, $w, $h) Add-Cube $g ($w / 2) ($h / 2) ($w * 0.48) }
}

# Banner: title bar background fading into the window background, a large
# cube and the name below it.
function New-Banner([int]$w, [int]$h) {
    New-Image $w $h {
        param($g, $w, $h)
        $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
        $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, (Get-Color $titleBg), (Get-Color 0x22, 0x25, 0x2B), 90.0
        $g.FillRectangle($bg, $rect)
        $r = $w * 0.30
        $cy = $h * 0.40
        Add-Cube $g ($w / 2) $cy $r
        $font = New-Object System.Drawing.Font 'Segoe UI Semibold', ([single]($w * 0.115)), ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Pixel)
        $fmt = New-Object System.Drawing.StringFormat
        $fmt.Alignment = 'Center'
        $text = New-Object System.Drawing.SolidBrush (Get-Color 0xDD, 0xE1, 0xE8)
        $g.DrawString('VirtualCraft', $font, $text, (New-Object System.Drawing.PointF ([single]($w / 2)), ([single]($cy + $r * 1.35))), $fmt)
    }
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = $sizes | ForEach-Object { , (New-Icon $_) }

# ICO with PNG-compressed images (Windows Vista and later).
$ms = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $ms
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i] % 256 # 0 = 256
    $w.Write([byte]$s); $w.Write([byte]$s); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $w.Write($img) }
$w.Flush()
[IO.File]::WriteAllBytes("$PSScriptRoot\virtualcraft.ico", $ms.ToArray())
[IO.File]::WriteAllBytes("$PSScriptRoot\virtualcraft.png", $images[-1])

# Wizard images for 100 %, 150 % and 200 % display scaling (Inno Setup picks
# the best fit; 164x314 and 55x55 are the 100 % sizes of WizardStyle=modern).
foreach ($scale in 100, 150, 200) {
    $f = $scale / 100
    $s = [int][Math]::Round(55 * $f)
    [IO.File]::WriteAllBytes("$PSScriptRoot\setup-small-$scale.png", (New-Image $s $s { param($g, $w, $h) Add-Cube $g ($w / 2) ($h / 2) ($w * 0.42) }))
    [IO.File]::WriteAllBytes("$PSScriptRoot\setup-large-$scale.png", (New-Banner ([int][Math]::Round(164 * $f)) ([int][Math]::Round(314 * $f))))
}
Write-Host "Images in $PSScriptRoot"
