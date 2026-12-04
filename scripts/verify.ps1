#Requires -Version 5.1
[CmdletBinding()]
param([string]$BuildDirectory = "build")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'project-tools.ps1')
$tools = Get-ScadaTools
if (-not $tools.CMake -or -not $tools.Toolchain) { throw 'Run setup.ps1 first.' }
$cmake = $tools.CMake
$ctest = Join-Path (Split-Path -Parent $cmake) "ctest.exe"
$env:PATH = "$(Join-Path $tools.Toolchain 'bin');$env:PATH"

Push-Location -LiteralPath $projectRoot
try {
    & $cmake -S . -B $BuildDirectory
    if ($LASTEXITCODE -ne 0) { throw "CMake configuration failed. Run setup.ps1 first." }
    & $cmake --build $BuildDirectory --parallel 4
    if ($LASTEXITCODE -ne 0) { throw "Build failed." }
    & $ctest --test-dir $BuildDirectory --output-on-failure --timeout 60
    if ($LASTEXITCODE -ne 0) { throw "Tests failed. See CTest output above." }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'test-portable-setup.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Portable cache/state checks failed.' }

    foreach ($file in @(Get-ChildItem -LiteralPath $projectRoot -Filter *.ps1 -Recurse |
                       Where-Object { $_.FullName -notmatch '[\\/]build[\\/]' })) {
        $parseTokens = $null
        $parseErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile(
            $file.FullName, [ref]$parseTokens, [ref]$parseErrors) | Out-Null
        if ($parseErrors.Count -gt 0) { throw "PowerShell syntax errors in $($file.FullName): $parseErrors" }
    }
    if (Get-Command node -ErrorAction SilentlyContinue) {
        & node scripts/test-ui-contract.cjs
        if ($LASTEXITCODE -ne 0) { throw "Required frontend controls are missing." }
        & node scripts/test-ui-state.cjs
        if ($LASTEXITCODE -ne 0) { throw "Frontend connection/telemetry state checks failed." }
        foreach ($asset in @("sender/ui/app.js", "receiver/ui/dashboard.js")) {
            & node --check $asset
            if ($LASTEXITCODE -ne 0) { throw "JavaScript syntax check failed: $asset" }
        }
    }
    Write-Host "Build, registered tests, and script syntax checks passed." -ForegroundColor Green
} finally {
    Pop-Location
}
