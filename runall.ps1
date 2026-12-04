#Requires -Version 5.1
<#
.SYNOPSIS
  Launch existing Sender/Receiver binaries. Run setup.ps1 separately to install,
  configure, build and test the project.
#>
[CmdletBinding()]
param([ValidateSet('Both', 'Sender', 'Receiver')][string]$Target = 'Both')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ScriptRoot = $PSScriptRoot
Set-Location -LiteralPath $ScriptRoot
$BuildDir = Join-Path $ScriptRoot 'build'
# Restart only selected apps belonging to this workspace.
$appNames = if ($Target -eq 'Both') { @('receiver_app', 'sender_gui') } elseif ($Target -eq 'Receiver') { @('receiver_app') } else { @('sender_gui') }
# Only check that the selected executable exists; never invoke setup or tools.
foreach ($appName in $appNames) {
    $appExe = Join-Path $BuildDir "$appName.exe"
    if (-not (Test-Path -LiteralPath $appExe -PathType Leaf)) {
        throw "Application is not built: $appExe. Run .\setup.ps1 once, then run this launcher again."
    }
}
foreach ($appName in $appNames) {
    $expectedExe = Join-Path $BuildDir "$appName.exe"
    Get-Process -Name $appName -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $expectedExe } |
        Stop-Process -Force -ErrorAction Stop
    # Edge can retain the old app window after its native backend exits. A new
    # --app process then hands off to it and exits, taking the new backend down.
    $dataDirectory = if ($appName -eq 'receiver_app') { 'receiver_data' } else { 'sender_data' }
    $profileArgument = '--user-data-dir="' + (Join-Path $BuildDir "$dataDirectory\web_profile") + '"'
    $appWindows = Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains('--app=') -and
            $_.CommandLine.IndexOf($profileArgument, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
    foreach ($appWindow in $appWindows) {
        $windowProcess = Get-Process -Id $appWindow.ProcessId -ErrorAction SilentlyContinue
        if ($windowProcess) {
            $null = $windowProcess.CloseMainWindow()
            if (-not $windowProcess.WaitForExit(2000)) {
                $windowProcess | Stop-Process -Force -ErrorAction Stop
            }
        }
    }
}

function Write-Status {
    param(
        [ValidateSet("OK", "WARNING", "ERROR", "INFO")]
        [string]$Level,
        [string]$Message
    )
    $color = switch ($Level) {
        "OK" { "Green" }
        "WARNING" { "Yellow" }
        "ERROR" { "Red" }
        default { "Cyan" }
    }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}

foreach ($appName in $appNames) {
    $appExe = Join-Path $BuildDir "$appName.exe"
    $port = if ($appName -eq 'receiver_app') { 18444 } else { 18443 }
    Write-Status INFO "Starting $appName..."
    $appProcess = Start-Process -FilePath $appExe -WorkingDirectory $ScriptRoot -WindowStyle Hidden -PassThru
    $ready = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        Start-Sleep -Milliseconds 300
        if ($appProcess.HasExited) { break }
        try {
            $response = Invoke-WebRequest -Uri "http://127.0.0.1:$port/" -UseBasicParsing -TimeoutSec 1
            if ($response.StatusCode -eq 200) { $ready = $true; break }
        } catch {}
    }
    if (-not $ready) {
        Write-Status ERROR "$appName did not become ready. Check port $port and the app error window."
        exit 1
    }
    Write-Status OK "$appName ready (PID $($appProcess.Id))."
}
exit 0
