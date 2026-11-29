# Starts the MSP 2016 local server and opens the desktop client once.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Msp2016.Services.ps1')

$mutex = New-Object System.Threading.Mutex($false, 'Global\MSP2016-Start')
if (-not $mutex.WaitOne(0)) {
    Write-Host 'Another start is already in progress.'
    exit 0
}

try {
    Start-MspServices

    if (Get-CimInstance -ClassName Win32_Process -Filter "Name='MSP2016.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath.Equals((Resolve-Path -LiteralPath $MspClient).Path, 'CurrentCultureIgnoreCase') }) {
        Write-Host 'The game is already running - not opening a second window.'
    } else {
        $env:MSP2016_URL = 'http://localhost:1600/flash.html'
        try {
            Start-Process -FilePath $MspClient -WorkingDirectory (Split-Path -Parent $MspClient)
        } finally {
            Remove-Item Env:\MSP2016_URL -ErrorAction SilentlyContinue
        }
    }

    Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'Watch-MSP2016.ps1')

    Write-Host ''
    Write-Host "Game  : http://localhost:1600/flash.html"
    Write-Host "Admin : http://localhost:1600/admin"
    Write-Host "Logs  : $MspRuntime"
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
