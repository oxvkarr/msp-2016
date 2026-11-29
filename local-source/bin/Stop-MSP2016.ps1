# Stops the services and the client that this install tree started.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Msp2016.Services.ps1')

# Stopped first, otherwise it restarts what is killed below.
Get-CimInstance -ClassName Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Watch-MSP2016.ps1*" -and $_.CommandLine -like "*$MspRoot*" } |
    ForEach-Object {
        Write-Host ("stopping watchdog (pid {0})" -f $_.ProcessId)
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }

Stop-MspServices $true

Write-Host 'Done. Data and logs are kept in runtime and data.'
