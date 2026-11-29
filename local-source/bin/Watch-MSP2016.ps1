# Restarts a service that stopped answering. Extra copies exit immediately.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Msp2016.Services.ps1')

$mutex = New-Object System.Threading.Mutex($false, 'Global\MSP2016-Watchdog')
if (-not $mutex.WaitOne(0)) { exit 0 }

$watchLog = Join-Path $MspRuntime 'watchdog.log'
New-Item -ItemType Directory -Path $MspRuntime -Force | Out-Null

function Write-Watch([string]$Message) {
    if ((Test-Path -LiteralPath $watchLog) -and ((Get-Item -LiteralPath $watchLog).Length -gt 524288)) {
        Remove-Item -LiteralPath $watchLog -Force
    }
    "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message" | Add-Content -LiteralPath $watchLog
}

Write-Watch "watchdog started (pid $PID)"
while ($true) {
    if (-not (Test-MspPort $MspPorts.gateway)) {
        Write-Watch 'gateway not answering - restarting the services'
        try { Start-MspServices } catch { Write-Watch $_.Exception.Message }
    }
    if (-not (Test-MspPort $MspPorts.policy)) {
        Write-Watch 'policy server not answering - restarting it'
        Start-MspNode 'server\policy-server.js' 'policy' @{} | Out-Null
    }
    Start-Sleep -Seconds 60
}
