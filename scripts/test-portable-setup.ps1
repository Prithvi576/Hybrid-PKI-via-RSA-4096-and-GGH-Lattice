#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'project-tools.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('scada-cache-test-' + [guid]::NewGuid())
$build = Join-Path $root 'build'
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $build 'CMakeFiles'),(Join-Path $build 'receiver_data'),(Join-Path $build 'sender_data') | Out-Null
    'saved receiver' | Set-Content -LiteralPath (Join-Path $build 'receiver_data\plc_state.dat')
    'saved sender' | Set-Content -LiteralPath (Join-Path $build 'sender_data\sequence.txt')
    "CMAKE_HOME_DIRECTORY:INTERNAL=C:/old/location`nCMAKE_CXX_COMPILER:FILEPATH=C:/old/g++.exe`nOPENSSL_ROOT_DIR:PATH=C:/old/ssl" | Set-Content -LiteralPath (Join-Path $build 'CMakeCache.txt')
    Reset-ScadaCacheIfMoved $root $build 'C:/new/g++.exe' 'C:/new/ssl'
    if (Test-Path -LiteralPath (Join-Path $build 'CMakeCache.txt')) { throw 'Stale cache retained' }
    if (Test-Path -LiteralPath (Join-Path $build 'CMakeFiles')) { throw 'Stale object metadata retained' }
    if ((Get-Content -LiteralPath (Join-Path $build 'receiver_data\plc_state.dat')) -ne 'saved receiver') { throw 'Receiver state lost' }
    if ((Get-Content -LiteralPath (Join-Path $build 'sender_data\sequence.txt')) -ne 'saved sender') { throw 'Sender state lost' }
    Write-Host 'PASS: moved build metadata reset preserves sender and receiver data.'
} finally {
    $resolved = [IO.Path]::GetFullPath($root)
    if ($resolved.StartsWith([IO.Path]::GetTempPath(), [StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $resolved) -like 'scada-cache-test-*') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
