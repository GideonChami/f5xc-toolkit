<#
.SYNOPSIS
  Read-only client-side check of a public HTTPS endpoint: DNS, TLS handshake, served certificate and chain.
  Does not use the F5 API and changes nothing.

.DESCRIPTION
  Shows what an external client sees when it connects:
    - DNS answer (public resolver 8.8.8.8 and the local resolver)
    - TLS protocol / cipher negotiated for TLS 1.2 and TLS 1.3 (when the OS supports it)
    - served leaf certificate: subject, SAN, issuer, NotBefore / NotAfter, SHA-1 thumbprint
      (a NotBefore close to the date a partner started failing = certificate was replaced;
       partners that pin the thumbprint or an old intermediate break on renewal)
    - chain as built by Windows, with any chain error
  Windows PowerShell 5.1 compatible.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Test-TlsEndpoint.ps1 -HostName app1.example.com
.EXAMPLE
  # connect to a specific IP (old VIP, hosts-file entry, ...) but still send SNI = HostName
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Test-TlsEndpoint.ps1 -HostName app1.example.com -ConnectTo 192.0.2.50
.EXAMPLE
  # handshake WITHOUT SNI (what a client calling https://<ip> or an SNI-less library sends)
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Test-TlsEndpoint.ps1 -HostName app1.example.com -ConnectTo 203.0.113.10 -NoSni
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostName,
    [int]$Port = 443,
    [string]$ConnectTo,      # IP to connect to instead of resolving HostName
    [switch]$NoSni           # do not send SNI (target host = the IP)
)
$target = if ($ConnectTo) { $ConnectTo } else { $HostName }
$sni = if ($NoSni) { $target } else { $HostName }   # SslStream sends no SNI when the target host is an IP literal
if ($NoSni -and -not $ConnectTo) { throw '-NoSni needs -ConnectTo <ip>' }
$ErrorActionPreference = 'Stop'

Write-Host "===== DNS: $HostName ====="
foreach ($srv in @('8.8.8.8', $null)) {
    $label = if ($srv) { "public ($srv)" } else { 'local resolver' }
    try {
        $r = if ($srv) { Resolve-DnsName $HostName -Server $srv -ErrorAction Stop } else { Resolve-DnsName $HostName -ErrorAction Stop }
        $txt = @($r | ForEach-Object { if ($_.IPAddress) { "$($_.Type) $($_.IPAddress)" } elseif ($_.NameHost) { "$($_.Type) $($_.NameHost)" } }) -join ' | '
        Write-Host ("  {0,-16}: {1}" -f $label, $txt)
    } catch { Write-Host ("  {0,-16}: FAILED - {1}" -f $label, $_.Exception.Message) }
}
Write-Host ''

Write-Host ("===== TCP {0}:{1}, SNI: {2} =====" -f $target, $Port, $(if ($NoSni) { '(none)' } else { $HostName }))
$protos = @(@{ n = 'TLS 1.2'; v = [Security.Authentication.SslProtocols]::Tls12 })
try { $protos += @{ n = 'TLS 1.3'; v = [Security.Authentication.SslProtocols]'Tls13' } } catch { }

$cert = $null
foreach ($p in $protos) {
    $tcp = $null; $ssl = $null
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $tcp.ReceiveTimeout = 10000; $tcp.SendTimeout = 10000
        $tcp.Connect($target, $Port)
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
        $ssl.AuthenticateAsClient($sni, $null, $p.v, $false)
        Write-Host ("===== {0}: OK - negotiated {1}, cipher {2} {3}-bit, hash {4}, key exchange {5}" -f $p.n, $ssl.SslProtocol, $ssl.CipherAlgorithm, $ssl.CipherStrength, $ssl.HashAlgorithm, $ssl.KeyExchangeAlgorithm)
        if (-not $cert) { $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate) }
    }
    catch {
        $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m += ' / ' + $_.Exception.InnerException.Message }
        Write-Host ("===== {0}: FAILED - {1}" -f $p.n, $m)
    }
    finally { if ($ssl) { $ssl.Dispose() }; if ($tcp) { $tcp.Close() } }
}
Write-Host ''

if ($cert) {
    $san = ($cert.Extensions | Where-Object { $_.Oid.FriendlyName -eq 'Subject Alternative Name' } | ForEach-Object { $_.Format($false) }) -join ''
    Write-Host '===== Served certificate ====='
    Write-Host ("  Subject    : {0}" -f $cert.Subject)
    Write-Host ("  SAN        : {0}" -f $san)
    Write-Host ("  Issuer     : {0}" -f $cert.Issuer)
    Write-Host ("  NotBefore  : {0}" -f $cert.NotBefore.ToString('yyyy-MM-dd HH:mm'))
    Write-Host ("  NotAfter   : {0}" -f $cert.NotAfter.ToString('yyyy-MM-dd HH:mm'))
    Write-Host ("  Thumbprint : {0}" -f $cert.Thumbprint)
    Write-Host ("  Key / sig  : {0} {1}-bit, {2}" -f $cert.PublicKey.Oid.FriendlyName, $cert.PublicKey.Key.KeySize, $cert.SignatureAlgorithm.FriendlyName)
    Write-Host ''
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ok = $ch.Build($cert)
    Write-Host ("===== Chain (built by this Windows): {0} =====" -f $(if ($ok) { 'VALID' } else { 'NOT VALID' }))
    $i = 0
    foreach ($e in $ch.ChainElements) {
        Write-Host ("  [{0}] {1}" -f $i, $e.Certificate.Subject)
        Write-Host ("      issuer {0} | valid {1} -> {2} | {3}" -f $e.Certificate.Issuer, $e.Certificate.NotBefore.ToString('yyyy-MM-dd'), $e.Certificate.NotAfter.ToString('yyyy-MM-dd'), $e.Certificate.Thumbprint)
        $i++
    }
    foreach ($s in $ch.ChainStatus) { Write-Host ("  chain status: {0} - {1}" -f $s.Status, $s.StatusInformation.Trim()) }
}
