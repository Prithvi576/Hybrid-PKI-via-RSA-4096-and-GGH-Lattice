#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputPath = '', [switch]$SourceOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputPath) { $OutputPath = Join-Path $projectRoot ('dist\SCADA-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.zip') }
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $OutputPath) { throw "Output already exists: $OutputPath" }
foreach ($name in @('sender_gui','receiver_app')) {
    $exe = Join-Path $projectRoot "build\$name.exe"
    if (Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }) {
        throw 'Close Sender and Receiver before exporting a consistent saved-state ZIP.'
    }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputPath) | Out-Null
$archive = [IO.Compression.ZipFile]::Open($OutputPath, [IO.Compression.ZipArchiveMode]::Create)
try {
    $items = @('CMakeLists.txt','.gitignore','README.md','setup.ps1','runall.ps1','run_s.ps1','run_r.ps1',
        'Person1','Person2','Person3','common','integration','sender','receiver','scripts','docs','pki_test_certs')
    if (-not $SourceOnly) { $items += @('build\sender_data','build\receiver_data') }
    foreach ($item in $items) {
        $path = Join-Path $projectRoot $item
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $path -File -Recurse -Force) {
            $relative = $file.FullName.Substring($projectRoot.Length + 1).Replace('\','/')
            if ($relative -match '(^|/)(\.git|\.vs|\.vscode|\.idea|\.aws|\.codex|node_modules|web_profile|__pycache__|CMakeFiles|Testing|cmake-build-[^/]+)(/|$)') { continue }
            if ($relative -match '(^|/)\.env($|\.)') { continue }
            if ($relative -match '(^|/)build/' -and $relative -notmatch '^build/(sender_data|receiver_data)/') { continue }
            if ($relative -match '\.(exe|dll|obj|o|a|lib|log|tmp|bak|zip|csr|srl)$') { continue }
            if ($SourceOnly -and $relative -like 'pki_test_certs/*' -and $relative -notin @('pki_test_certs/README.md','pki_test_certs/revoked_serials.txt')) { continue }
            if ($SourceOnly -and $relative -match '\.(key|p12|pfx|der)$') { continue }
            if ($SourceOnly -and $relative -like '*.pem' -and $relative -notlike 'Person2/pki_test_certs/*.pem') { continue }
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName,
                ('Hybrid-PKI-SCADA/' + $relative), [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    }
} finally { $archive.Dispose() }
Write-Host "[OK] ZIP ready: $OutputPath"
if (-not $SourceOnly) { Write-Host 'Includes saved app state and matching local demo keys. Share this bundle with your trusted teammate.' }
