<#
.SYNOPSIS
  Read-only post-quantum readiness inventory for Windows.
  Part of cyber-alchemist-toolkit, released with Tipton on Security. License: MIT. No warranty.

.DESCRIPTION
  Changes nothing. Collects:
    1. Certificates in the machine and user stores (key algorithm, size or curve, signature hash, expiry).
    2. Optional certificate files from a folder (-Path), so you can also inspect exports from appliances.
    3. Schannel TLS curve and cipher suite order (TLS module, Windows 10 / Server 2016 and later).
    4. Windows OpenSSH server host keys and KexAlgorithms, if OpenSSH Server is installed.
    5. AD CS certificate templates and their key algorithms (needs the ActiveDirectory module and a domain).
    6. Kerberos accounts still allowing RC4 or DES (classical hygiene, not a quantum issue; -IncludeKerberos).
  Writes a CSV and prints a summary.

  Priority values:
    ACT   weak today (RSA < 2048, SHA-1/MD5 signatures, RC4/DES Kerberos)
    PLAN  classical public-key material that needs a post-quantum replacement on your roadmap
    OK    post-quantum or hybrid already in place
    INFO  context

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\pqc-inventory.ps1
.EXAMPLE
  .\pqc-inventory.ps1 -Path C:\exports\certs -IncludeADCS -IncludeKerberos -OutDir C:\temp
#>
[CmdletBinding()]
param(
  [string]$Path,
  [switch]$IncludeADCS,
  [switch]$IncludeKerberos,
  [string]$OutDir = "."
)

$ErrorActionPreference = 'Continue'
$stamp   = Get-Date -Format 'yyyyMMdd-HHmmss'
$scanner = [Environment]::MachineName
$results = New-Object System.Collections.Generic.List[object]

function Add-Finding($Category, $Target, $Item, $Algorithm, $Detail, $Priority, $Finding) {
  $results.Add([pscustomobject]@{
    ScanTime = $stamp; Scanner = $scanner; Category = $Category; Target = $Target; Item = $Item
    Algorithm = $Algorithm; Detail = $Detail; Priority = $Priority; Finding = $Finding })
}

# Public key OIDs
$OidMap = @{
  '1.2.840.113549.1.1.1'      = 'RSA'
  '1.2.840.10045.2.1'         = 'ECC'
  '1.3.101.112'               = 'Ed25519'
  '1.3.101.113'               = 'Ed448'
  '1.2.840.10040.4.1'         = 'DSA'
  '2.16.840.1.101.3.4.3.17'   = 'ML-DSA-44'
  '2.16.840.1.101.3.4.3.18'   = 'ML-DSA-65'
  '2.16.840.1.101.3.4.3.19'   = 'ML-DSA-87'
  '2.16.840.1.101.3.4.4.1'    = 'ML-KEM-512'
  '2.16.840.1.101.3.4.4.2'    = 'ML-KEM-768'
  '2.16.840.1.101.3.4.4.3'    = 'ML-KEM-1024'
}
# DER-encoded named-curve OIDs found in the ECC public key parameters
$CurveMap = @{
  '06082A8648CE3D030107' = 'P-256'
  '06052B81040022'       = 'P-384'
  '06052B81040023'       = 'P-521'
  '06052B8104000A'       = 'secp256k1'
  '06092B2403030208010107' = 'brainpoolP256r1'
}

function Get-CertKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
  $oid = $Cert.PublicKey.Oid.Value
  $alg = $OidMap[$oid]
  if (-not $alg) {
    if ($oid -match '^2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|3[01])$') { $alg = 'SLH-DSA' }
    else { $alg = "$($Cert.PublicKey.Oid.FriendlyName) ($oid)" }
  }
  $size = ''
  switch ($alg) {
    'RSA' {
      try { $size = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert).KeySize } catch { }
      if (-not $size) { try { $size = $Cert.PublicKey.GetRSAPublicKey().KeySize } catch { } }
      if (-not $size) { try { $size = $Cert.PublicKey.Key.KeySize } catch { } }
    }
    'ECC' {
      $hex = ($Cert.PublicKey.EncodedParameters.RawData | ForEach-Object { $_.ToString('X2') }) -join ''
      $curve = $CurveMap[$hex]
      if (-not $curve) { $curve = "curve $hex" }
      $alg = "ECC $curve"
    }
  }
  [pscustomobject]@{ Algorithm = $alg; Size = $size; Signature = $Cert.SignatureAlgorithm.FriendlyName }
}

function Test-IsCA($Cert) {
  foreach ($e in $Cert.Extensions) {
    if ($e.Oid.Value -eq '2.5.29.19') {
      try { return ([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$e).CertificateAuthority } catch { }
      try { return (New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($e, $e.Critical)).CertificateAuthority } catch { }
    }
  }
  return $false
}

function Test-Cert($Cert, $Source) {
  $k = Get-CertKeyInfo $Cert
  $algText = if ($k.Size) { "$($k.Algorithm) $($k.Size)" } else { $k.Algorithm }
  $p = 'PLAN'; $f = 'Classical certificate key. Needs a post-quantum (ML-DSA) or composite replacement on the roadmap.'
  if ($k.Algorithm -match '^(ML-DSA|SLH-DSA|ML-KEM)') { $p = 'OK'; $f = 'Post-quantum key.' }
  elseif ($k.Algorithm -eq 'RSA' -and $k.Size -and [int]$k.Size -lt 2048) { $p = 'ACT'; $f = 'RSA key under 2048 bits is weak today.' }
  elseif ($k.Algorithm -eq 'DSA') { $p = 'ACT'; $f = 'DSA key is deprecated.' }
  elseif ($k.Algorithm -match 'P-256' -and (Test-IsCA $Cert)) {
    $f = 'CA key on ECDSA P-256. If this CA is publicly trusted, Chrome 164+ blocks every chain through it from March 15, 2027. If it is a private CA, plan a move to P-384 or RSA-3072+.' }
  elseif ($k.Algorithm -match 'P-256') {
    $f = 'ECDSA P-256 key. Chrome asks site operators to move server keys off P-256, and the Dec 2026 NSA checklist flags curves below P-384; prioritize replacement.' }
  elseif ($k.Algorithm -match 'secp256k1|brainpoolP256|Ed25519') {
    $f = "$($k.Algorithm) key. The Dec 2026 NSA checklist flags curves below P-384 and Ed25519; prioritize replacement." }
  if ($k.Signature -match 'sha1|md5') { $p = 'ACT'; $f = "Signed with $($k.Signature), which is weak today. Reissue. $f" }
  $detail = "sig=$($k.Signature); expires=$($Cert.NotAfter.ToString('yyyy-MM-dd')); thumbprint=$($Cert.Thumbprint)"
  Add-Finding 'certificate' $Source $Cert.Subject $algText $detail $p $f
}

# ---------------------------------------------------------------- 1. certificate stores
$onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
if ($onWindows) {
  $stores = 'Cert:\LocalMachine\My','Cert:\LocalMachine\Root','Cert:\LocalMachine\CA',
            'Cert:\LocalMachine\TrustedPublisher','Cert:\LocalMachine\WebHosting','Cert:\CurrentUser\My'
  foreach ($s in $stores) {
    if (Test-Path $s) {
      Get-ChildItem $s -ErrorAction SilentlyContinue |
        Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2] } |
        ForEach-Object { Test-Cert $_ $s }
    }
  }
}

# ---------------------------------------------------------------- 2. certificate files
if ($Path) {
  if (Test-Path $Path) {
    Get-ChildItem -Path $Path -Recurse -File -Include *.cer,*.crt,*.pem,*.der -ErrorAction SilentlyContinue |
      Select-Object -First 2000 | ForEach-Object {
        $file = $_.FullName
        $raw = [System.IO.File]::ReadAllText($file)
        $blocks = [regex]::Matches($raw, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
        if ($blocks.Count -gt 0) {
          foreach ($b in $blocks) {
            try {
              $bytes = [Convert]::FromBase64String(($b.Groups[1].Value -replace '\s',''))
              Test-Cert ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)) $file
            } catch { Add-Finding 'certificate' $file 'parse' '' $_.Exception.Message 'INFO' 'Could not parse certificate.' }
          }
        } else {
          try { Test-Cert ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($file)) $file }
          catch { Add-Finding 'certificate' $file 'parse' '' $_.Exception.Message 'INFO' 'Could not parse certificate.' }
        }
      }
  } else { Add-Finding 'certificate' $Path 'path' '' '' 'INFO' 'Path not found.' }
}

# ---------------------------------------------------------------- 3. Schannel
if ($onWindows -and (Get-Command Get-TlsEccCurve -ErrorAction SilentlyContinue)) {
  $curves = (Get-TlsEccCurve) -join ', '
  $pq = $curves -match 'MLKEM|ML-KEM|Kyber'
  $p = if ($pq) { 'OK' } else { 'INFO' }
  $msg = if ($pq) { 'Schannel offers a post-quantum hybrid group.' } else { 'No post-quantum group in the Schannel curve order. Track Microsoft guidance for ML-KEM hybrid support in Schannel for your Windows build.' }
  Add-Finding 'schannel' 'localhost' 'TLS curve order' $curves '' $p $msg
  $tls13 = Get-TlsCipherSuite -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'TLS_AES_*' -or $_.Name -like 'TLS_CHACHA20*' }
  if ($tls13) { Add-Finding 'schannel' 'localhost' 'TLS 1.3 suites' (($tls13.Name) -join ', ') '' 'INFO' 'TLS 1.3 suites present (a prerequisite for hybrid key exchange).' }
  else        { Add-Finding 'schannel' 'localhost' 'TLS 1.3 suites' 'none' '' 'ACT' 'No TLS 1.3 suites. Hybrid PQ key exchange requires TLS 1.3.' }
}

# ---------------------------------------------------------------- 4. Windows OpenSSH server
$sshDir = if ($onWindows -and $env:ProgramData) { Join-Path $env:ProgramData 'ssh' } else { $null }
if ($sshDir -and (Test-Path $sshDir)) {
  $cfg = Join-Path $sshDir 'sshd_config'
  if (Test-Path $cfg) {
    $kex = (Select-String -Path $cfg -Pattern '^\s*KexAlgorithms\s+(\S+)' | Select-Object -First 1).Matches.Groups[1].Value
    if (-not $kex) { Add-Finding 'ssh-server' 'localhost' 'KexAlgorithms' 'default' (& ssh -V 2>&1) 'INFO' 'Not pinned; defaults depend on the installed OpenSSH version (PQ kex needs 9.0+ for sntrup, 9.9+ for ML-KEM).' }
    elseif ($kex -match 'mlkem768x25519|sntrup761x25519') { Add-Finding 'ssh-server' 'localhost' 'KexAlgorithms' $kex '' 'OK' 'sshd offers post-quantum hybrid key exchange.' }
    else { Add-Finding 'ssh-server' 'localhost' 'KexAlgorithms' $kex '' 'ACT' 'sshd is pinned to classical-only key exchange.' }
  }
  Get-ChildItem $sshDir -Filter 'ssh_host_*_key.pub' -ErrorAction SilentlyContinue | ForEach-Object {
    $type = ((Get-Content $_.FullName -TotalCount 1) -split ' ')[0]
    $p = if ($type -match 'ssh-dss') { 'ACT' } else { 'PLAN' }
    Add-Finding 'ssh-hostkey' 'localhost' $_.Name $type '' $p 'Classical host key (signature).'
  }
}

# ---------------------------------------------------------------- 5. AD CS templates
if ($IncludeADCS) {
  if (Get-Module -ListAvailable ActiveDirectory) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    try {
      $cn = (Get-ADRootDSE).configurationNamingContext
      $base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$cn"
      Get-ADObject -SearchBase $base -Filter * -Properties displayName,'msPKI-Minimal-Key-Size','msPKI-RA-Application-Policies','msPKI-Template-Schema-Version' |
        Where-Object { $_.ObjectClass -eq 'pKICertificateTemplate' } | ForEach-Object {
          $pol = [string]$_.'msPKI-RA-Application-Policies'
          $alg = 'RSA'
          if ($pol -match 'msPKI-Asymmetric-Algorithm`PZPWSTR`([^`]+)') { $alg = $Matches[1] }
          $size = $_.'msPKI-Minimal-Key-Size'
          $p = 'PLAN'; $f = 'Template issues classical keys. Plan a PQ or composite template when your PKI supports it.'
          if ($alg -eq 'RSA' -and $size -and [int]$size -lt 2048) { $p = 'ACT'; $f = 'Template allows RSA keys under 2048 bits.' }
          Add-Finding 'adcs-template' $base $_.displayName "$alg min $size" "schema v$($_.'msPKI-Template-Schema-Version')" $p $f
        }
    } catch { Add-Finding 'adcs-template' 'domain' 'query' '' $_.Exception.Message 'INFO' 'Could not read certificate templates.' }
  } else { Add-Finding 'adcs-template' 'domain' 'module' '' '' 'INFO' 'ActiveDirectory module not installed (RSAT).' }
}

# ---------------------------------------------------------------- 6. Kerberos hygiene
if ($IncludeKerberos) {
  if (Get-Module -ListAvailable ActiveDirectory) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    try {
      Get-ADObject -LDAPFilter '(msDS-SupportedEncryptionTypes=*)' -Properties 'msDS-SupportedEncryptionTypes',sAMAccountName |
        ForEach-Object {
          $e = [int]$_.'msDS-SupportedEncryptionTypes'
          if ($e -band 0x7) {   # 0x1 DES-CBC-CRC, 0x2 DES-CBC-MD5, 0x4 RC4-HMAC
            Add-Finding 'kerberos' $_.sAMAccountName 'msDS-SupportedEncryptionTypes' ('0x{0:X}' -f $e) '' 'ACT' 'Account allows RC4 or DES. Classical weakness; move to AES only.'
          }
        }
    } catch { Add-Finding 'kerberos' 'domain' 'query' '' $_.Exception.Message 'INFO' 'Could not read encryption types.' }
  }
}

# ---------------------------------------------------------------- output
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$csv = Join-Path $OutDir "pqc-inventory-$scanner-$stamp.csv"
$results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
Write-Host ''
Write-Host 'Post-quantum readiness inventory complete.'
foreach ($p in 'ACT','PLAN','OK','INFO') {
  $n = @($results | Where-Object Priority -eq $p).Count
  Write-Host ("  {0,-5}: {1}" -f $p, $n)
}
Write-Host "Findings: $csv"
