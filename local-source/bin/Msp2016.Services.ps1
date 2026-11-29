# Shared service helpers for the MSP 2016 local server launchers.
# Dot-sourced by Start-MSP2016.ps1, Stop-MSP2016.ps1 and Watch-MSP2016.ps1.
# Every path is resolved from this file's location, so the install tree can be
# moved or installed anywhere without editing it.

$ErrorActionPreference = 'Stop'

$MspRoot    = Split-Path -Parent $PSScriptRoot
$MspApp     = Join-Path $MspRoot 'app'
$MspEngine  = Join-Path $MspRoot 'engine'
$MspRuntime = Join-Path $MspRoot 'runtime'
$MspData    = Join-Path $MspRoot 'data\db'
$MspNode    = Join-Path $MspEngine 'node\node.exe'
$MspMongod  = Join-Path $MspEngine 'mongodb\mongod.exe'
$MspClient  = Join-Path $MspRoot 'client\MSP2016.exe'
$MspMedia   = Join-Path $MspRoot 'media\api\helloserver.js'

$MspPorts = [ordered]@{
    database = 27017
    gateway  = 1600
    policy   = 843
    xmpp     = 5222
}

function Initialize-MspDirectories {
    foreach ($dir in @($MspRuntime, $MspData)) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    }
}

function Test-MspPort([int]$Port) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(1500)) { $client.EndConnect($iar); return $true }
    } catch {} finally { $client.Close() }
    return $false
}

function Wait-MspPort([int]$Port, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-MspPort $Port) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Start-MspNode([string]$ScriptPath, [string]$LogName, [hashtable]$Environment, [string]$WorkingDir) {
    if (-not $WorkingDir) { $WorkingDir = $MspApp }
    foreach ($key in $Environment.Keys) { Set-Item -Path "Env:\$key" -Value $Environment[$key] }
    try {
        return Start-Process -FilePath $MspNode -ArgumentList $ScriptPath `
            -WorkingDirectory $WorkingDir `
            -RedirectStandardOutput (Join-Path $MspRuntime "$LogName.out.log") `
            -RedirectStandardError  (Join-Path $MspRuntime "$LogName.err.log") `
            -NoNewWindow -PassThru
    } finally {
        foreach ($key in $Environment.Keys) { Remove-Item -Path "Env:\$key" -ErrorAction SilentlyContinue }
    }
}

function Start-MspDatabase {
    if (Test-MspPort $MspPorts.database) {
        Write-Host 'MongoDB already answers on :27017 - using the running instance.'
        return
    }
    if (-not (Test-Path -LiteralPath $MspMongod)) { throw "bundled mongod not found at $MspMongod" }
    Write-Host 'Starting the bundled MongoDB on :27017...'
    Start-Process -FilePath $MspMongod -WindowStyle Hidden -PassThru `
        -ArgumentList @(
            '--dbpath', "`"$MspData`"",
            '--logpath', "`"$MspRuntime\mongod.log`"",
            '--port', "$($MspPorts.database)",
            '--bind_ip', '127.0.0.1'
        ) | Out-Null
    if (-not (Wait-MspPort $MspPorts.database 40)) {
        throw 'MongoDB did not start. See runtime\mongod.log.'
    }
}

function Initialize-MspDatabase {
    $marker = Join-Path $MspRuntime 'database-initialized'
    if (Test-Path -LiteralPath $marker) { return }
    Write-Host 'Preparing the database (system personas only)...'
    & $MspNode (Join-Path $MspApp 'tools\db-init.js') '--mode' 'init'
    if ($LASTEXITCODE -ne 0) { throw "database initialisation failed (exit $LASTEXITCODE)" }
    Set-Content -LiteralPath $marker -Value (Get-Date).ToString('s')
}

function Start-MspServices {
    Initialize-MspDirectories
    Start-MspDatabase
    Initialize-MspDatabase

    if (-not (Test-MspPort $MspPorts.gateway)) {
        if (-not (Test-Path -LiteralPath $MspNode)) { throw "bundled node not found at $MspNode" }
        Write-Host 'Starting the game server on :1600...'
        Start-MspNode 'server\index.js' 'gateway' @{ PORT = '80' } | Out-Null
    }

    if (-not (Test-MspPort $MspPorts.policy)) {
        Write-Host 'Starting the Flash policy server on :843...'
        Start-MspNode 'server\policy-server.js' 'policy' @{} | Out-Null
    }

    if ((Test-Path -LiteralPath $MspMedia) -and -not (Test-MspPort 18080)) {
        Write-Host 'Starting the media relay on :18080/:1935...'
        Start-MspNode (Join-Path $MspRoot 'media\api\helloserver.js') 'media' @{
            HELLO_PORT         = '18080'
            RTMP_PORT          = '1935'
            PRESENCE_PINS_PATH = (Join-Path $MspRuntime 'presence-pins.json')
        } (Join-Path $MspRoot 'media\api') | Out-Null
    }

    if (-not (Wait-MspPort $MspPorts.gateway 40)) {
        throw 'The game server is not answering on :1600. See runtime\gateway.err.log.'
    }
    Wait-MspPort $MspPorts.policy 10 | Out-Null
    Wait-MspPort $MspPorts.xmpp 10 | Out-Null
}

function Stop-MspServices([bool]$IncludeClient) {
    # Match on the executable path rather than the process name, so a node or
    # mongod started from somewhere else on the machine is left alone.
    $executables = @($MspNode, $MspMongod)
    if ($IncludeClient) { $executables += $MspClient }
    $filter = "Name='node.exe' OR Name='mongod.exe' OR Name='MSP2016.exe'"
    $running = Get-CimInstance -ClassName Win32_Process -Filter $filter -ErrorAction SilentlyContinue
    foreach ($proc in $running) {
        $isOurs = $false
        foreach ($exe in $executables) {
            if (-not (Test-Path -LiteralPath $exe)) { continue }
            if ($proc.ExecutablePath -and
                $proc.ExecutablePath.Equals((Resolve-Path -LiteralPath $exe).Path, 'CurrentCultureIgnoreCase')) {
                $isOurs = $true
                break
            }
        }
        if (-not $isOurs) { continue }
        Write-Host ("stopping {0} (pid {1})" -f $proc.Name, $proc.ProcessId)
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
}
