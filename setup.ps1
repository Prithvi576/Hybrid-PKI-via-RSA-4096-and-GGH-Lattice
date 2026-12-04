#Requires -Version 5.1
<#
.SYNOPSIS
  Configure this Windows project at its current location, preserving app data.
#>
[CmdletBinding()]
param([switch]$SkipInstall, [switch]$SkipTests)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This setup supports 64-bit Windows.' }
$projectRoot = $PSScriptRoot
Set-Location -LiteralPath $projectRoot
. (Join-Path $projectRoot 'scripts\project-tools.ps1')
$tools = Get-ScadaTools
$packages = @()
if (-not $tools.CMake) { $packages += 'Kitware.CMake' }
if (-not $tools.Compiler) { $packages += 'BrechtSanders.WinLibs.POSIX.UCRT' }
if (-not $tools.OpenSslRoot) { $packages += 'ShiningLight.OpenSSL.Dev' }
if (-not $tools.Edge) { $packages += 'Microsoft.Edge' }
foreach ($package in $packages) {
    if ($SkipInstall) { throw "Missing dependency $package. Run setup.ps1 without -SkipInstall or configure SCADA_TOOLCHAIN / OPENSSL_ROOT_DIR." }
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'Install Microsoft App Installer (winget), then rerun setup.ps1.' }
    & winget install --exact --id $package --accept-package-agreements --accept-source-agreements --disable-interactivity
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { throw "Dependency installation failed: $package (exit $LASTEXITCODE)" }
}
$tools = Get-ScadaTools
if (-not $tools.CMake -or -not $tools.Compiler -or -not $tools.OpenSslRoot -or -not $tools.Edge) { throw 'Dependencies could not be located after installation. Set SCADA_TOOLCHAIN and OPENSSL_ROOT_DIR if installed in custom folders, and ensure Microsoft Edge is installed.' }
$toolBin = Join-Path $tools.Toolchain 'bin'
$make = Join-Path $toolBin 'mingw32-make.exe'
if (-not (Test-Path -LiteralPath $make)) { throw "MinGW make not found: $make" }
$env:PATH = "$toolBin;$(Join-Path $tools.OpenSslRoot 'bin');$env:PATH"
$env:OPENSSL_ROOT_DIR = $tools.OpenSslRoot
# Generate only missing or incompatible demo fixtures. Existing matching keys,
# sender messages, receiver state, audit history and revocations are retained.
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $projectRoot 'scripts\generate_test_certs.ps1')
if ($LASTEXITCODE -ne 0) { throw 'Certificate provisioning failed; build was stopped.' }
$build = Join-Path $projectRoot 'build'
Reset-ScadaCacheIfMoved -ProjectRoot $projectRoot -BuildDirectory $build -Compiler $tools.Compiler -OpenSslRoot $tools.OpenSslRoot
& $tools.CMake -S $projectRoot -B $build -G 'MinGW Makefiles' '-DCMAKE_BUILD_TYPE=Release' "-DCMAKE_CXX_COMPILER=$($tools.Compiler.Replace('\','/'))" "-DCMAKE_MAKE_PROGRAM=$($make.Replace('\','/'))" "-DOPENSSL_ROOT_DIR=$($tools.OpenSslRoot.Replace('\','/'))"
if ($LASTEXITCODE -ne 0) { throw 'CMake configuration failed.' }
& $tools.CMake --build $build --parallel 4
if ($LASTEXITCODE -ne 0) { throw 'Project build failed.' }
if (-not $SkipTests) {
    & (Join-Path (Split-Path -Parent $tools.CMake) 'ctest.exe') --test-dir $build --output-on-failure --timeout 60
    if ($LASTEXITCODE -ne 0) { throw 'Project tests failed.' }
}
$state = [ordered]@{ projectRoot=$projectRoot; completedUtc=(Get-Date).ToUniversalTime().ToString('o'); cmake=$tools.CMake; toolchain=$tools.Toolchain; opensslRoot=$tools.OpenSslRoot }
$state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $build 'setup_state.json') -Encoding UTF8
Write-Host '[OK] Setup complete. Use .\runall.ps1, .\run_s.ps1 or .\run_r.ps1.' -ForegroundColor Green
