param(
    [string]$OutputDir = "",
    [ValidateSet("Player", "Dev")][string]$Flavor = "Player",
    [string]$RemoteGatewayUrl = "https://msp-2016.onrender.com",
    [string]$RemoteAssetBaseUrl = "https://pub-2ec8e3c2f0a24e46ab1defac06482eb3.r2.dev"
)

$ErrorActionPreference = "Stop"

$appDir = Resolve-Path (Join-Path $PSScriptRoot "..")
$winDir = Resolve-Path (Join-Path $appDir "..\..")
$repoDir = Resolve-Path (Join-Path $winDir "..")

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoDir "dist\MSP-2016-$Flavor"
}

$outputPath = [System.IO.Path]::GetFullPath($OutputDir)
$winPath = [System.IO.Path]::GetFullPath($winDir)
$repoPath = [System.IO.Path]::GetFullPath($repoDir)

if ($outputPath -eq $winPath -or $winPath.StartsWith($outputPath, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "OutputDir cannot be the current client folder: $outputPath"
}

if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDir already exists. Choose an empty destination: $outputPath"
}
$required = @(
    (Join-Path $winDir "MSP.exe"),
    (Join-Path $appDir "pepflashplayer.dll"),
    (Join-Path $appDir "package-lock.json"),
    (Join-Path $appDir "node_modules\express\package.json")
)
foreach ($file in $required) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing required Windows client input: $file"
    }
}
New-Item -ItemType Directory -Path $outputPath | Out-Null

$runtimeItems = @(
    "MSP.exe",
    "icudtl.dat",
    "libEGL.dll",
    "libGLESv2.dll",
    "resources.pak",
    "chrome_100_percent.pak",
    "chrome_200_percent.pak",
    "snapshot_blob.bin",
    "v8_context_snapshot.bin",
    "ffmpeg.dll",
    "d3dcompiler_47.dll",
    "vk_swiftshader.dll",
    "vulkan-1.dll",
    "vk_swiftshader_icd.json",
    "locales",
    "swiftshader"
)

foreach ($item in $runtimeItems) {
    $src = Join-Path $winDir $item
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $outputPath $item) -Recurse -Force
    }
}

$targetApp = Join-Path $outputPath "resources\app"
New-Item -ItemType Directory -Path $targetApp | Out-Null

$appItems = @(
    "app.js",
    "main.js",
    "package.json",
    "package-lock.json",
    "logo.png",
    "pepflashplayer.dll",
    "README.md"
)

foreach ($item in $appItems) {
    $src = Join-Path $appDir $item
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $targetApp $item) -Force
    }
}

$nodeModules = Join-Path $appDir "node_modules"
$targetModules = Join-Path $targetApp "node_modules"
New-Item -ItemType Directory -Path $targetModules | Out-Null
Get-ChildItem -LiteralPath $nodeModules | Where-Object { $_.Name -notin @("electron", "@electron", ".bin") } | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $targetModules -Recurse -Force
}
if ($Flavor -eq "Dev") {
    Rename-Item -LiteralPath (Join-Path $outputPath "MSP.exe") -NewName "MSP-Debug.exe"
}
$launcher = if ($Flavor -eq "Dev") { "MSP-Debug.exe" } else { "MSP.exe" }
$debugFlag = if ($Flavor -eq "Dev") { 1 } else { 0 }

$envContent = @"
MSP_DEBUG=$debugFlag
MSP_SERVER_ONLY=0
MSP_LOCALE=pl_PL
REMOTE_GATEWAY_URL=$RemoteGatewayUrl
REMOTE_ASSET_BASE_URL=$RemoteAssetBaseUrl
REMOTE_ASSET_CACHE=0
REAL_MSP_PROXY=0
"@
Set-Content -Path (Join-Path $targetApp ".env") -Value $envContent -Encoding ASCII

$readme = @"
MSP Client Slim

Uruchamianie:
1. Uruchom $launcher.
2. Zaakceptuj komunikat prywatnego serwera.
3. Zaloguj sie kontem z API projektu 2016.

Ten klient nie trzyma duzego lokalnego katalogu public/ ani asset-cache.
Assety pobiera z Cloudflare/R2:
$RemoteAssetBaseUrl

Gateway/API:
$RemoteGatewayUrl
"@
Set-Content -Path (Join-Path $outputPath "README-URUCHOM.txt") -Value $readme -Encoding UTF8

$sizeMb = [math]::Round(((Get-ChildItem -LiteralPath $outputPath -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 2)
Write-Host "Slim client ready: $outputPath"
Write-Host "Size: $sizeMb MB"
