$ErrorActionPreference = "Stop"

$desktopDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $desktopDir
$icoPath = Join-Path $desktopDir "app.ico"
$customIconPath = Join-Path $desktopDir "app-icon.png"
if (-not (Test-Path $customIconPath)) {
    $customIconPath = Join-Path $rootDir "public\app-icon.png"
}
$faviconIcoPath = Join-Path $rootDir "public\favicon.ico"
$csPath = Join-Path $desktopDir "Launcher.cs"
$outExe = Join-Path $rootDir "APIKeyVault.exe"

Add-Type -AssemblyName System.Drawing

function New-MasterBitmap {
    $size = 256
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    # 圆角矩形裁剪路径
    $margin = 8
    $rectSize = $size - ($margin * 2)
    $radius = 48
    $d = $radius * 2
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc($margin, $margin, $d, $d, 180, 90)
    $path.AddArc($margin + $rectSize - $d, $margin, $d, $d, 270, 90)
    $path.AddArc($margin + $rectSize - $d, $margin + $rectSize - $d, $d, $d, 0, 90)
    $path.AddArc($margin, $margin + $rectSize - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    if (Test-Path $customIconPath) {
        $srcImg = [System.Drawing.Image]::FromFile($customIconPath)
        $g.SetClip($path)
        $g.DrawImage($srcImg, $margin, $margin, $rectSize, $rectSize)
        $g.ResetClip()
        $rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(140, 212, 180, 131), 4)
        $g.DrawPath($rimPen, $path)
        $rimPen.Dispose()
        $srcImg.Dispose()
        $path.Dispose()
        $g.Dispose()
        return $bmp
    }

    # 蓝紫星空渐变填充
    $gradRect = New-Object System.Drawing.Rectangle($margin, $margin, $rectSize, $rectSize)
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $gradRect,
        [System.Drawing.Color]::FromArgb(255, 79, 70, 229),
        [System.Drawing.Color]::FromArgb(255, 14, 165, 233),
        45.0
    )
    $g.FillPath($bgBrush, $path)

    # 外框高光描边
    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(110, 255, 255, 255), 5)
    $g.DrawPath($borderPen, $path)

    # 钥匙主体（白金渐变质感）
    $keyBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Rectangle(48, 70, 160, 120)),
        [System.Drawing.Color]::FromArgb(255, 255, 255, 255),
        [System.Drawing.Color]::FromArgb(255, 253, 230, 138),
        35.0
    )
    $keyPen = New-Object System.Drawing.Pen($keyBrush, 18)
    $keyPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $keyPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $keyPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    # 钥匙圆环
    $g.DrawEllipse($keyPen, 56, 84, 72, 72)

    # 钥匙内芯亮点
    $coreBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(245, 255, 255, 255))
    $g.FillEllipse($coreBrush, 82, 110, 20, 20)

    # 钥匙柄与齿
    $g.DrawLine($keyPen, 128, 120, 198, 120)
    $g.DrawLine($keyPen, 198, 120, 198, 154)
    $g.DrawLine($keyPen, 170, 120, 170, 148)

    # 右上角星芒装饰
    $starBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 254, 240, 138))
    $starPoints = [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF(192, 48)),
        (New-Object System.Drawing.PointF(198, 64)),
        (New-Object System.Drawing.PointF(214, 70)),
        (New-Object System.Drawing.PointF(198, 76)),
        (New-Object System.Drawing.PointF(192, 92)),
        (New-Object System.Drawing.PointF(186, 76)),
        (New-Object System.Drawing.PointF(170, 70)),
        (New-Object System.Drawing.PointF(186, 64))
    )
    $g.FillPolygon($starBrush, $starPoints)

    $starBrush.Dispose()
    $coreBrush.Dispose()
    $keyPen.Dispose()
    $keyBrush.Dispose()
    $borderPen.Dispose()
    $bgBrush.Dispose()
    $path.Dispose()
    $g.Dispose()
    return $bmp
}

function Write-MultiSizeIco {
    param(
        [System.Drawing.Bitmap]$MasterBmp,
        [string]$OutputIcoPath,
        [int[]]$Sizes = @(16, 32, 48, 128)
    )

    $frames = New-Object System.Collections.Generic.List[byte[]]

    foreach ($s in $Sizes) {
        $resized = New-Object System.Drawing.Bitmap($s, $s, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $g = [System.Drawing.Graphics]::FromImage($resized)
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.DrawImage($MasterBmp, 0, 0, $s, $s)
        $g.Dispose()

        $ms = New-Object System.IO.MemoryStream
        $resized.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $frames.Add($ms.ToArray())
        $ms.Dispose()
        $resized.Dispose()
    }

    $fs = New-Object System.IO.FileStream($OutputIcoPath, [System.IO.FileMode]::Create)
    $bw = New-Object System.IO.BinaryWriter($fs)

    # ICONDIR (6 bytes)
    $bw.Write([UInt16]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]$Sizes.Count)

    $offset = 6 + ($Sizes.Count * 16)
    for ($i = 0; $i -lt $Sizes.Count; $i++) {
        $dim = if ($Sizes[$i] -ge 256) { [byte]0 } else { [byte]$Sizes[$i] }
        $bytes = $frames[$i]
        $bw.Write($dim)
        $bw.Write($dim)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([UInt16]1)
        $bw.Write([UInt16]32)
        $bw.Write([UInt32]$bytes.Length)
        $bw.Write([UInt32]$offset)
        $offset += $bytes.Length
    }

    foreach ($bytes in $frames) {
        $bw.Write($bytes)
    }

    $bw.Flush()
    $bw.Close()
    $fs.Close()
}

Write-Host "正在生成多尺寸应用图标..."
$master = New-MasterBitmap
Write-MultiSizeIco -MasterBmp $master -OutputIcoPath $icoPath -Sizes @(16, 32, 48, 128)
Write-MultiSizeIco -MasterBmp $master -OutputIcoPath $faviconIcoPath -Sizes @(16, 32, 48)
$master.Dispose()

$libDir = Join-Path $desktopDir "lib"
$wvCore = Join-Path $libDir "Microsoft.Web.WebView2.Core.dll"
$wvWinForms = Join-Path $libDir "Microsoft.Web.WebView2.WinForms.dll"
$wvLoader = Join-Path $libDir "WebView2Loader.dll"

if (-not ((Test-Path $wvCore) -and (Test-Path $wvWinForms) -and (Test-Path $wvLoader))) {
    Write-Host "正在下载官方 Microsoft.Web.WebView2 控件包..."
    New-Item -ItemType Directory -Path $libDir -Force | Out-Null
    $ver = "1.0.2903.40"
    $nupkgUrl = "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/$ver/microsoft.web.webview2.$ver.nupkg"
    $tmpZip = Join-Path $env:TEMP "webview2_$ver.zip"
    $tmpExtract = Join-Path $env:TEMP "webview2_extract_$ver"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $nupkgUrl -OutFile $tmpZip -TimeoutSec 30
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path $tmpExtract) { Remove-Item $tmpExtract -Recurse -Force }
        [System.IO.Compression.ZipFile]::ExtractToDirectory($tmpZip, $tmpExtract)
        $coreSrc = Get-ChildItem -Path (Join-Path $tmpExtract "lib") -Recurse -Filter "Microsoft.Web.WebView2.Core.dll" | Where-Object { $_.Directory.Name -like "net4*" } | Select-Object -First 1
        $wfSrc = Get-ChildItem -Path (Join-Path $tmpExtract "lib") -Recurse -Filter "Microsoft.Web.WebView2.WinForms.dll" | Where-Object { $_.Directory.Name -like "net4*" } | Select-Object -First 1
        $loaderSrc = Get-ChildItem -Path (Join-Path $tmpExtract "runtimes\win-x64") -Recurse -Filter "WebView2Loader.dll" | Select-Object -First 1
        if (-not ($coreSrc -and $wfSrc -and $loaderSrc)) {
            throw "WebView2 NuGet 包中未找到所需的 net4x DLL 或 win-x64 WebView2Loader.dll"
        }
        Copy-Item $coreSrc.FullName $wvCore -Force
        Copy-Item $wfSrc.FullName $wvWinForms -Force
        Copy-Item $loaderSrc.FullName $wvLoader -Force
    } finally {
        Remove-Item $tmpZip -ErrorAction SilentlyContinue
        if (Test-Path $tmpExtract) { Remove-Item $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

$cscCandidates = @(
    "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$csc = $cscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $csc) {
    throw "未找到 .NET Framework 4.x 编译器 csc.exe"
}

Write-Host "正在编译原生 WebView2 桌面客户端 APIKeyVault.exe..."
& $csc /nologo /optimize+ /platform:x64 /target:winexe `
    "/out:$outExe" `
    "/win32icon:$icoPath" `
    "/resource:$icoPath,ApiKeyVault.app.ico" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    "/r:$wvCore" "/r:$wvWinForms" `
    $csPath

if ($LASTEXITCODE -ne 0) {
    throw "csc.exe 编译失败，退出码: $LASTEXITCODE"
}

$exeInfo = Get-Item $outExe
Write-Host ("编译成功: {0} ({1} bytes)" -f $exeInfo.FullName, $exeInfo.Length)
