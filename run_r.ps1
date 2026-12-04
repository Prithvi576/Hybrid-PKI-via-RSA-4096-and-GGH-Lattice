#Requires -Version 5.1
[CmdletBinding()]
param()
& (Join-Path $PSScriptRoot 'runall.ps1') -Target Receiver
exit $LASTEXITCODE
