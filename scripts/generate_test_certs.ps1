#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDir = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) { $OutputDir = Join-Path $projectRoot 'pki_test_certs' }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
. (Join-Path $PSScriptRoot 'project-tools.ps1')
$tools = Get-ScadaTools
if (-not $tools.OpenSslRoot) { throw 'OpenSSL development tools not found. Run setup.ps1.' }
$openssl = Join-Path $tools.OpenSslRoot 'bin\openssl.exe'
function Invoke-CertTool {
    param([string[]]$Arguments, [switch]$AllowFailure)
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $openssl @Arguments 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($code -ne 0 -and -not $AllowFailure) { throw "OpenSSL failed: $output" }
    [pscustomobject]@{ Code=$code; Text=$output.Trim() }
}
function Assert-KeyMatches {
    param([string]$Key, [string]$Certificate)
    $keyPublic = (Invoke-CertTool -Arguments @('pkey','-in',$Key,'-pubout')).Text
    $certPublic = (Invoke-CertTool -Arguments @('x509','-in',$Certificate,'-pubkey','-noout')).Text
    if ($keyPublic -ne $certPublic) { throw "Certificate/private key mismatch: $Certificate. Existing identities were preserved; repair this pair explicitly." }
}
$caKey = Join-Path $OutputDir 'test_ca.key'
$caPem = Join-Path $OutputDir 'test_ca.pem'
if ((Test-Path -LiteralPath $caPem) -and -not (Test-Path -LiteralPath $caKey)) {
    throw 'The demo CA certificate exists without its signing key. Restore the matching test_ca.key or use a fresh empty fixture folder; setup will not silently replace your trust identity.'
}
if (-not (Test-Path -LiteralPath $caKey)) {
    Invoke-CertTool -Arguments @('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',$caKey) | Out-Null
}
if (-not (Test-Path -LiteralPath $caPem)) {
    Invoke-CertTool -Arguments @('req','-x509','-new','-key',$caKey,'-out',$caPem,'-days','3650','-subj','/CN=Test Root CA') | Out-Null
}
Assert-KeyMatches $caKey $caPem
$ext = Join-Path $OutputDir 'extensions.cnf'
'keyUsage=digitalSignature' | Set-Content -LiteralPath $ext -Encoding ASCII
$noUsage = Join-Path $OutputDir 'no_usage.cnf'
'keyUsage=keyEncipherment' | Set-Content -LiteralPath $noUsage -Encoding ASCII
$addresses = @('127.0.0.1','0.0.0.0')
$addresses += @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress)
$addresses = @($addresses | Select-Object -Unique)
$serverExt = Join-Path $OutputDir 'server_ext.cnf'
$serverConfig = @('basicConstraints=CA:FALSE','keyUsage=digitalSignature,keyEncipherment','extendedKeyUsage=serverAuth','subjectAltName=@alt_names','','[alt_names]','DNS.1=localhost','DNS.2=scada.local')
for ($i=0; $i -lt $addresses.Count; $i++) { $serverConfig += "IP.$($i+1)=$($addresses[$i])" }
$serverConfig | Set-Content -LiteralPath $serverExt -Encoding ASCII
$fixtures = @(
    @{Name='test_operator'; Key='test_operator'; Subject='/CN=Operator_A'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D88'; Days=365; Ext=$ext; Bits=4096},
    @{Name='test_operator_noggh'; Key='test_operator_noggh'; Subject='/CN=Operator_NoGGH/O=SCADA_Test/C=US'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D58'; Days=365; Ext=$ext; Bits=4096},
    @{Name='test_client'; Key='test_client'; Subject='/CN=SCADA Test Client'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D55'; Days=365; Ext=$ext; Bits=2048},
    @{Name='test_expired'; Key='test_expired'; Subject='/CN=Expired Test Client'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D57'; Days=-1; Ext=$ext; Bits=2048},
    @{Name='test_no_usage'; Key='no_usage'; Subject='/CN=SCADA Client Without Digital Signature'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D56'; Days=365; Ext=$noUsage; Bits=2048},
    @{Name='test_server'; Key='test_server'; Subject='/CN=localhost'; Serial='62B06B535AC3E36C518EED2A239DEEFF61936D99'; Days=365; Ext=$serverExt; Bits=2048}
)
foreach ($fixture in $fixtures) {
    $key = Join-Path $OutputDir ($fixture.Key + '.key')
    $pem = Join-Path $OutputDir ($fixture.Name + '.pem')
    $needsCertificate = -not (Test-Path -LiteralPath $pem) -or (Get-Item -LiteralPath $pem -ErrorAction SilentlyContinue).Length -eq 0
    if (-not (Test-Path -LiteralPath $key)) {
        Invoke-CertTool -Arguments @('genpkey','-algorithm','RSA','-pkeyopt',"rsa_keygen_bits:$($fixture.Bits)",'-out',$key) | Out-Null
        $needsCertificate = $true
    } elseif (-not $needsCertificate) { Assert-KeyMatches $key $pem }
    if (-not $needsCertificate) {
        $chain = Invoke-CertTool -Arguments @('verify','-no_check_time','-CAfile',$caPem,$pem) -AllowFailure
        $needsCertificate = $chain.Code -ne 0
        if ($fixture.Days -gt 0) {
            $expiry = Invoke-CertTool -Arguments @('x509','-in',$pem,'-noout','-checkend','86400') -AllowFailure
            $needsCertificate = $needsCertificate -or $expiry.Code -ne 0
        }
        if ($fixture.Name -eq 'test_server') {
            foreach ($address in $addresses) {
                $match = Invoke-CertTool -Arguments @('x509','-in',$pem,'-noout','-checkip',$address) -AllowFailure
                if ($match.Text -like '*does NOT match*') { $needsCertificate = $true }
            }
        }
    }
    if ($needsCertificate) {
        Write-Host "[INFO] Provisioning $($fixture.Name) with its matching local key."
        $csr = Join-Path $OutputDir ($fixture.Name + '.csr')
        Invoke-CertTool -Arguments @('req','-new','-key',$key,'-out',$csr,'-subj',$fixture.Subject) | Out-Null
        if ($fixture.Days -lt 0) {
            # OpenSSL 4 rejects negative -days. Issue the expired test fixture
            # with explicit historical validity through the stable CA command.
            $temporaryCa = Join-Path $OutputDir ('expired-ca-' + [guid]::NewGuid())
            New-Item -ItemType Directory -Path $temporaryCa | Out-Null
            try {
                [IO.File]::WriteAllText((Join-Path $temporaryCa 'index.txt'), '')
                $fixture.Serial | Set-Content -LiteralPath (Join-Path $temporaryCa 'serial') -Encoding ASCII
                $caDirectory = $temporaryCa.Replace('\','/')
                $configuration = @('[ca]','default_ca=fixture','[fixture]',
                    ('database="' + $caDirectory + '/index.txt"'), ('serial="' + $caDirectory + '/serial"'),
                    ('new_certs_dir="' + $caDirectory + '"'), ('certificate="' + $caPem.Replace('\','/') + '"'),
                    ('private_key="' + $caKey.Replace('\','/') + '"'),
                    'default_md=sha256','policy=subject','x509_extensions=usage',
                    '[subject]','commonName=supplied','[usage]','keyUsage=digitalSignature')
                $configurationPath = Join-Path $temporaryCa 'ca.cnf'
                $configuration | Set-Content -LiteralPath $configurationPath -Encoding ASCII
                Invoke-CertTool -Arguments @('ca','-batch','-notext','-config',$configurationPath,
                    '-in',$csr,'-out',$pem,'-startdate','20200101000000Z','-enddate','20200102000000Z') | Out-Null
            } finally {
                $resolvedTemporary = [IO.Path]::GetFullPath($temporaryCa)
                if ($resolvedTemporary.StartsWith($OutputDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -and
                    (Split-Path -Leaf $resolvedTemporary) -like 'expired-ca-*') {
                    Remove-Item -LiteralPath $resolvedTemporary -Recurse -Force
                }
            }
        } else {
            Invoke-CertTool -Arguments @('x509','-req','-in',$csr,'-CA',$caPem,'-CAkey',$caKey,'-set_serial',('0x'+$fixture.Serial),'-out',$pem,'-days',[string]$fixture.Days,'-extfile',$fixture.Ext) | Out-Null
        }
        Remove-Item -LiteralPath $csr -Force
    }
}
$rogueKey = Join-Path $OutputDir 'wrong_ca.key'
$roguePem = Join-Path $OutputDir 'test_wrong_ca.pem'
if (-not (Test-Path -LiteralPath $rogueKey)) {
    Invoke-CertTool -Arguments @('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',$rogueKey) | Out-Null
    Invoke-CertTool -Arguments @('req','-x509','-new','-key',$rogueKey,'-out',$roguePem,'-days','365','-subj','/CN=Untrusted Test CA') | Out-Null
} elseif (-not (Test-Path -LiteralPath $roguePem)) {
    Invoke-CertTool -Arguments @('req','-x509','-new','-key',$rogueKey,'-out',$roguePem,'-days','365','-subj','/CN=Untrusted Test CA') | Out-Null
}
Assert-KeyMatches $rogueKey $roguePem
$revocations = Join-Path $OutputDir 'revoked_serials.txt'
if (-not (Test-Path -LiteralPath $revocations)) { '62B06B535AC3E36C518EED2A239DEEFF61936D55' | Set-Content -LiteralPath $revocations -Encoding ASCII }
Write-Host '[OK] Demo certificate/key pairs verified; existing matching identities retained.' -ForegroundColor Green
