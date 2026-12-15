<#
.SYNOPSIS
  Read-only F5 Distributed Cloud (XC) audit runner.

.DESCRIPTION
  Sends HTTP GET requests only. Each run writes to its own folder:
  data\<RunName>_<yyyyMMdd-HHmmss>\

  Scopes:
    Connect      - auth/connectivity check (lists pool + LB counts, writes nothing else)
    OriginPools  - maps HTTP LBs -> origin pools -> origin IPs and finds shared origins
    WafPolicies  - WAF (app_firewall) enforcement mode vs. name, and which LBs use each
    AccessLogs   - access logs of one LB for the last N hours (-Hours, max 720) or since a date (-Since 2026-01-15),
                   summarized by site / status / origin IP. -SrcIp a,b,c or -SrcIpFile <txt> = per-client report
                   for a list of IPs (log query uses POST, read-only)
    AllowList    - compares an LB's service-policy IPs with a desired list (-AllowListCsv), GET only
    OriginTls    - LB certificate chain, origin pool TLS settings and trusted CA list contents, GET only
    SecurityEvents - WAF/bot/policy events of one LB vs. its traffic, exclusion coverage vs. a reference LB
                   (-RefLoadBalancer name or domain, -HomeCountry 2-letter code for the % column); log/event queries use POST, read-only
    Inventory    - full security-config snapshot: every LB, WAF policy, service policy and IP prefix set, GET only
    AuditLogs    - who changed an object (-ObjectName) since -Since / last -Hours: user, time, method, prefixes added/removed
                   (audit-log query uses POST, read-only)

  Windows PowerShell 5.1 compatible. Run from Windows PowerShell (not WSL):
  the token file is DPAPI-encrypted and can only be read on Windows by the same user.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope Connect -RunName conn-test
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope OriginPools -RunName shared-origins
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope AccessLogs -RunName partner-check -LoadBalancer app1-external-lb -Since 2026-01-15 -SrcIpFile .\examples\src-ips.example.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Connect', 'OriginPools', 'WafPolicies', 'AccessLogs', 'AllowList', 'OriginTls', 'SecurityEvents', 'Inventory', 'AuditLogs')][string]$Scope,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$RunName,
    [string]$Namespace,
    [string]$LoadBalancer,
    [ValidateRange(1, 720)][int]$Hours = 24,
    [string]$Since,
    [int]$MaxRecords = 100000,
    [string]$AllowListCsv,
    [string]$SrcIp,
    [string]$SrcIpFile,
    [string]$RefLoadBalancer,
    [string]$HomeCountry,
    [string]$ObjectName
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root    = $PSScriptRoot
if ($SrcIpFile -and -not (Test-Path $SrcIpFile) -and (Test-Path (Join-Path $PSScriptRoot $SrcIpFile))) { $SrcIpFile = Join-Path $PSScriptRoot $SrcIpFile }
if ($AllowListCsv -and -not (Test-Path $AllowListCsv) -and (Test-Path (Join-Path $PSScriptRoot $AllowListCsv))) { $AllowListCsv = Join-Path $PSScriptRoot $AllowListCsv }
$cfgPath = Join-Path $Root 'config.json'
if (-not (Test-Path $cfgPath)) { throw "config.json not found in $Root" }
$Config = Get-Content $cfgPath -Raw | ConvertFrom-Json

if (-not $Namespace) { $Namespace = $Config.defaultNamespace }
$BaseUrl = $Config.consoleUrl.TrimEnd('/')

# ---- Token ----
$credFile = [Environment]::ExpandEnvironmentVariables($Config.credentialsPath)
if (-not (Test-Path $credFile)) {
    throw "Credential file not found: $credFile. Run scripts\Bootstrap-F5Audit.ps1 first."
}
$sec  = Import-Clixml $credFile
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try     { $Headers = @{ Authorization = 'APIToken ' + [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr); Accept = 'application/json' } }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

# ---- Read-only GET helper (the only function that talks to F5 XC) ----
function Invoke-F5Get([string]$Path) {
    $uri = "$BaseUrl$Path"
    try {
        return Invoke-RestMethod -Method Get -Headers $Headers -Uri $uri -TimeoutSec 60
    }
    catch {
        $code = ''
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        $hint = switch ($code) {
            401 { ' - token invalid or expired' }
            403 { ' - token lacks read permission on this namespace' }
            404 { ' - object/namespace not found' }
            default { '' }
        }
        throw "GET $Path failed (HTTP $code)$hint : $($_.Exception.Message)"
    }
}

# ---- Read-only log query helper (POST body, no config change) ----
function Invoke-F5Post([string]$Path, $Body) {
    $uri  = "$BaseUrl$Path"
    $json = $Body | ConvertTo-Json -Depth 10
    try {
        return Invoke-RestMethod -Method Post -Headers $Headers -Uri $uri -Body $json -ContentType 'application/json' -TimeoutSec 120
    }
    catch {
        $code = ''; $rb = ''
        if ($_.Exception.Response) {
            $code = [int]$_.Exception.Response.StatusCode
            try { $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream()); $rb = $sr.ReadToEnd() } catch { }
        }
        if (-not $rb -and $_.ErrorDetails) { $rb = $_.ErrorDetails.Message }
        if ($rb.Length -gt 400) { $rb = $rb.Substring(0, 400) }
        throw "POST $Path failed (HTTP $code) : $($_.Exception.Message) $rb"
    }
}

# ---- Scope handlers ----
. (Join-Path $Root 'scripts\Scope-OriginPools.ps1')   # also provides shared helpers
. (Join-Path $Root 'scripts\Scope-WafPolicies.ps1')
. (Join-Path $Root 'scripts\Scope-AccessLogs.ps1')
. (Join-Path $Root 'scripts\Scope-AllowList.ps1')
. (Join-Path $Root 'scripts\Scope-OriginTls.ps1')
. (Join-Path $Root 'scripts\Scope-SecurityEvents.ps1')
. (Join-Path $Root 'scripts\Scope-Inventory.ps1')
. (Join-Path $Root 'scripts\Scope-AuditLogs.ps1')

# ---- Run folder + transcript ----
$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\{0}_{1}" -f $RunName, $stamp)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null

try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "Namespace: $Namespace"
    Write-Host "Scope    : $Scope"
    Write-Host "Output   : $OutDir"
    Write-Host ''

    switch ($Scope) {
        'Connect' {
            $p = Invoke-F5Get "/api/config/namespaces/$Namespace/origin_pools"
            $l = Invoke-F5Get "/api/config/namespaces/$Namespace/http_loadbalancers"
            Write-Host ("OK - token works. origin_pools: {0}, http_loadbalancers: {1}" -f @($p.items).Count, @($l.items).Count)
        }
        'OriginPools' { Invoke-ScopeOriginPools }
        'WafPolicies' { Invoke-ScopeWafPolicies }
        'AccessLogs'  { Invoke-ScopeAccessLogs }
        'AllowList'   { Invoke-ScopeAllowList }
        'OriginTls'   { Invoke-ScopeOriginTls }
        'SecurityEvents' { Invoke-ScopeSecurityEvents }
        'Inventory'   { Invoke-ScopeInventory }
        'AuditLogs'   { Invoke-ScopeAuditLogs }
    }
}
finally {
    Stop-Transcript | Out-Null
}
