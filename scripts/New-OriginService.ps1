<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): creates a NEW service in F5 XC by cloning a reference
  service: IP prefix set, allow-list service policy, health check, public + private origin pool,
  external HTTP LB and (optional) internal HTTP LB.

.DESCRIPTION
  Default is DRY-RUN: reads the reference objects, checks that nothing with the new names / domain / internal VIP
  exists, prints everything that would be created and saves each request body (proposed-*.json).
  Nothing is sent unless -Apply is given AND you type the service name.

  Safety:
    - nothing existing is modified or deleted by -Apply (only POST = create)
    - stops if any new object name already exists, if the domain is used by another LB, or if the internal VIP is used
    - stops if a referenced object (prefix sets, service policies, certificate, WAF policy) is missing
    - objects are created in dependency order; created.json lists what was created
    - if a step fails, the script prints the rollback command
    - -RollbackFrom <created.json> -Apply deletes ONLY what that run created, in reverse order (type ROLLBACK)
    - the DNS name is NOT touched: nothing sends traffic to the new LB until you change DNS

  Windows PowerShell 5.1. Uses config.json and the DPAPI token like Invoke-F5Audit.ps1.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\New-OriginService.ps1 -PlanFile .\examples\new-service-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\New-OriginService.ps1 -PlanFile .\examples\new-service-plan.example.json -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\New-OriginService.ps1 -RollbackFrom .\data\<run>\created.json -Apply
#>
[CmdletBinding()]
param(
    [string]$PlanFile,
    [string]$RollbackFrom,
    [string]$Namespace,
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Root = Split-Path $here -Parent
foreach ($v in 'PlanFile', 'RollbackFrom') {
    $p = Get-Variable $v -ValueOnly
    if ($p -and -not (Test-Path $p) -and (Test-Path (Join-Path $Root $p))) { Set-Variable $v (Join-Path $Root $p) }
}
if (-not $PlanFile -and -not $RollbackFrom) { throw 'Give -PlanFile <json>, or -RollbackFrom <created.json>.' }
if ($PlanFile -and $RollbackFrom)          { throw 'Use either -PlanFile or -RollbackFrom, not both.' }

$Config = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
if (-not $Namespace) { $Namespace = $Config.defaultNamespace }
$BaseUrl = $Config.consoleUrl.TrimEnd('/')
$credFile = [Environment]::ExpandEnvironmentVariables($Config.credentialsPath)
if (-not (Test-Path $credFile)) { throw "Credential file not found: $credFile" }
$sec  = Import-Clixml $credFile
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try     { $Headers = @{ Authorization = 'APIToken ' + [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr); Accept = 'application/json' } }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

$api = "/api/config/namespaces/$Namespace"

function Invoke-F5([string]$Method, [string]$Path, [string]$Json, [switch]$Allow404) {
    $uri = "$BaseUrl$Path"
    try {
        if ($Json) { return Invoke-RestMethod -Method $Method -Headers $Headers -Uri $uri -Body ([Text.Encoding]::UTF8.GetBytes($Json)) -ContentType 'application/json' -TimeoutSec 120 }
        return Invoke-RestMethod -Method $Method -Headers $Headers -Uri $uri -TimeoutSec 60
    }
    catch {
        $code = ''; $body = ''
        if ($_.Exception.Response) {
            $code = [int]$_.Exception.Response.StatusCode
            try { $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream()); $body = $sr.ReadToEnd() } catch { }
        }
        if (-not $code -and $_.Exception.Message -match '\(404\)') { $code = 404 }
        if ($Allow404 -and $code -eq 404) { return $null }
        if (-not $body -and $_.ErrorDetails) { $body = $_.ErrorDetails.Message }
        throw "$Method $Path failed (HTTP $code): $($_.Exception.Message) $body"
    }
}
function Get-Prop($o, [string]$n) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n }; return $null }
function Copy-Obj($o) { return ($o | ConvertTo-Json -Depth 100 | ConvertFrom-Json) }
function Get-ReplaceSpec([string]$kind, [string]$name) {
    $o = Invoke-F5 GET ("$api/$kind/$name" + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $rf = Get-Prop $o 'replace_form'
    if (-not $rf -or -not (Get-Prop $rf 'spec')) { throw "The API did not return a replace_form for $kind/$name - stopping (nothing created)." }
    return $rf.spec
}
function Test-Exists([string]$kind, [string]$name) { return [bool](Invoke-F5 GET "$api/$kind/$name" -Allow404) }
function New-Meta([string]$name, [string]$desc) {
    return [pscustomobject]@{ name = $name; namespace = $Namespace; description = "$desc"; disable = $false }
}
function New-Ref([string]$name, [string]$tenant) {
    $r = [pscustomobject]@{ namespace = $Namespace; name = $name }
    if ($tenant) { $r | Add-Member -NotePropertyName tenant -NotePropertyValue $tenant }
    return $r
}
function Assert-Json($obj, [string]$what) {
    $j = $obj | ConvertTo-Json -Depth 100
    $null = $j | ConvertFrom-Json
    if ($j -match '"Count"\s*:\s*\d+\s*[,}]') { throw "JSON sanity check failed for $what. Nothing sent." }
    return $j
}

$mode  = if ($RollbackFrom) { 'rollback' } else { 'create' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$tag   = if ($PlanFile) { ((Get-Content $PlanFile -Raw | ConvertFrom-Json).service) } else { 'x' }
$OutDir = Join-Path $Root ("data\change-newservice-{0}-{1}_{2}_{3}" -f $mode, $tag, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "Namespace: $Namespace"
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    # ================= ROLLBACK =================
    if ($RollbackFrom) {
        $cr = @(Get-Content $RollbackFrom -Raw | ConvertFrom-Json)
        Write-Host 'Objects created by that run (will be deleted in reverse order):'
        $cr | Format-Table kind, name -AutoSize | Out-String -Width 200 | Write-Host
        if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing deleted. Re-run with -Apply to delete.'; return }
        $a = Read-Host 'Type ROLLBACK to delete these objects, anything else to cancel'
        if ($a -ne 'ROLLBACK') { Write-Host 'Cancelled - nothing deleted.'; return }
        for ($i = $cr.Count - 1; $i -ge 0; $i--) {
            $c = $cr[$i]
            Write-Host ("Deleting {0} {1} ..." -f $c.kind, $c.name)
            Invoke-F5 DELETE "$api/$($c.kind)/$($c.name)" -Allow404 | Out-Null
        }
        Write-Host 'Rollback finished.' -ForegroundColor Green
        return
    }

    # ================= PLAN =================
    $Plan = Get-Content $PlanFile -Raw | ConvertFrom-Json
    $svc    = "$($Plan.service)"
    $domain = "$($Plan.domain)"
    $desc   = "$($Plan.description)"
    if (-not $svc -or -not $domain) { throw 'Plan needs service and domain.' }
    $nIpset = "$($Plan.ipPrefixSet.name)"; $nPol = "$($Plan.servicePolicy.name)"; $nHc = "$($Plan.healthCheck.name)"
    $nPub = "$svc-public-ip-origin-pool"; $nPriv = "$svc-private-ip-origin-pool"
    $nExt = "$svc-external-lb"; $nInt = "$svc-internal-lb"
    $withInt = [bool]$Plan.createInternal
    $ref = $Plan.references

    # ---- 1. nothing may exist yet ----
    Write-Host '[1] Checking that the new objects do not exist yet ...'
    $checks = @(
        @('ip_prefix_sets', $nIpset), @('service_policys', $nPol), @('healthchecks', $nHc),
        @('origin_pools', $nPub), @('http_loadbalancers', $nExt))
    if ($withInt) { $checks += ,@('origin_pools', $nPriv); $checks += ,@('http_loadbalancers', $nInt) }
    foreach ($c in $checks) { if (Test-Exists $c[0] $c[1]) { throw "$($c[0])/$($c[1]) already exists. Stopping - nothing created." } }
    Write-Host '    OK - none of the new names exists.'

    # ---- 2. domain / VIP must be free ----
    Write-Host '[2] Checking that the domain and internal VIP are not used by any LB (reads every LB) ...'
    $lbs = Invoke-F5 GET "$api/http_loadbalancers"
    foreach ($it in @($lbs.items)) {
        $o = Invoke-F5 GET "$api/http_loadbalancers/$($it.name)"
        if (@($o.spec.domains) -contains $domain) { throw "Domain $domain is already used by LB $($it.name). Stopping." }
        $ac = Get-Prop $o.spec 'advertise_custom'
        if ($withInt -and $ac) {
            foreach ($w in @(Get-Prop $ac 'advertise_where')) {
                $v = Get-Prop (Get-Prop $w 'virtual_site_with_vip') 'ip'
                if ($v -and $v -eq "$($Plan.internalVip)") { throw "Internal VIP $v is already used by LB $($it.name). Stopping." }
            }
        }
    }
    Write-Host ("    OK - domain {0} and VIP {1} are free." -f $domain, $(if ($withInt) { $Plan.internalVip } else { '(no internal LB)' }))

    # ---- 3. referenced objects must exist ----
    Write-Host '[3] Checking referenced objects ...'
    foreach ($s in @($Plan.servicePolicy.prefixSets)) {
        if ($s -ne $nIpset -and -not (Test-Exists 'ip_prefix_sets' $s)) { throw "IP prefix set $s not found. Stopping." }
    }
    foreach ($p in @($Plan.externalChainBefore)) { if (-not (Test-Exists 'service_policys' $p)) { throw "Service policy $p not found. Stopping." } }
    if (-not (Test-Exists 'app_firewalls' "$($Plan.wafPolicy)")) { throw "WAF policy $($Plan.wafPolicy) not found. Stopping." }
    Write-Host '    OK'

    # ---- 4. reference specs ----
    Write-Host '[4] Reading the reference service ...'
    $refPubSpec = Get-ReplaceSpec 'origin_pools' $ref.publicPool
    $refExtSpec = Get-ReplaceSpec 'http_loadbalancers' $ref.externalLb
    if ($withInt) { $refPrivSpec = Get-ReplaceSpec 'origin_pools' $ref.privatePool; $refIntSpec = Get-ReplaceSpec 'http_loadbalancers' $ref.internalLb }
    $tenant = $null
    $asp = Get-Prop $refExtSpec 'active_service_policies'
    if ($asp) { $t = @($asp.policies) | Where-Object { Get-Prop $_ 'tenant' } | Select-Object -First 1; if ($t) { $tenant = $t.tenant } }
    $cert0 = @($refExtSpec.https.tls_cert_params.certificates)[0]
    $certName = $cert0.name
    if (-not (Test-Exists 'certificates' $certName)) { throw "Certificate $certName (used by the reference LB) not found. Stopping." }
    Write-Host ("    Certificate: {0}   Tenant: {1}" -f $certName, $tenant)

    # ---- 5. build the objects ----
    $objs = New-Object System.Collections.Generic.List[object]   # each: @{ kind; name; body }

    # 5a. IP prefix set
    $pl = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($Plan.ipPrefixSet.prefixes)) { $pl.Add([pscustomobject]@{ ipv4_prefix = "$($x.prefix)"; description = "$($x.description)" }) }
    $objs.Add([pscustomobject]@{ kind = 'ip_prefix_sets'; name = $nIpset; body = [pscustomobject]@{
        metadata = (New-Meta $nIpset "$($Plan.ipPrefixSet.description)")
        spec = [pscustomobject]@{ ipv4_prefixes = $pl.ToArray() } } })

    # 5b. allow-list service policy (default deny)
    $setRefs = New-Object System.Collections.Generic.List[object]
    foreach ($s in @($Plan.servicePolicy.prefixSets)) { $setRefs.Add((New-Ref $s $tenant)) }
    $objs.Add([pscustomobject]@{ kind = 'service_policys'; name = $nPol; body = [pscustomobject]@{
        metadata = (New-Meta $nPol "$($Plan.servicePolicy.description)")
        spec = [pscustomobject]@{ algo = 'FIRST_MATCH'; any_server = [pscustomobject]@{}
            allow_list = [pscustomobject]@{ ip_prefix_set = $setRefs.ToArray(); default_action_deny = [pscustomobject]@{} } } } })

    # 5c. health check
    $hcHeaders = [pscustomobject]@{ Connection = 'close' }
    $objs.Add([pscustomobject]@{ kind = 'healthchecks'; name = $nHc; body = [pscustomobject]@{
        metadata = (New-Meta $nHc "$desc")
        spec = [pscustomobject]@{
            http_health_check = [pscustomobject]@{ host_header = $domain; path = "$($Plan.healthCheck.path)"; headers = $hcHeaders
                request_headers_to_remove = @(); use_http2 = $false
                expected_status_codes = @(@($Plan.healthCheck.expectedStatusCodes) | ForEach-Object { "$_" }); expected_response = '' }
            timeout = 3; interval = 15; jitter = 0; unhealthy_threshold = 1; healthy_threshold = 3; jitter_percent = 30 } } })

    # 5d. origin pools (public pool for the external LB, private pool for the internal LB)
    function New-PoolSpec($refSpec) {
        $s = Copy-Obj $refSpec
        $o = @($s.origin_servers)[0]
        if (-not (Get-Prop $o 'private_ip')) { throw 'Reference pool origin is not a private_ip origin - not handled. Stopping.' }
        $o.private_ip.ip = "$($Plan.origin.ip)"
        $s.use_tls.sni = $domain
        $s.port = [int]$Plan.origin.port
        $hc0 = @($s.healthcheck)[0]
        $hcRef = Copy-Obj $hc0
        $hcRef.name = $nHc
        $s.healthcheck = @($hcRef)
        return $s
    }
    $objs.Add([pscustomobject]@{ kind = 'origin_pools'; name = $nPub; body = [pscustomobject]@{ metadata = (New-Meta $nPub $desc); spec = (New-PoolSpec $refPubSpec) } })
    if ($withInt) { $objs.Add([pscustomobject]@{ kind = 'origin_pools'; name = $nPriv; body = [pscustomobject]@{ metadata = (New-Meta $nPriv $desc); spec = (New-PoolSpec $refPrivSpec) } }) }

    # 5e. external LB
    $e = Copy-Obj $refExtSpec
    $e.domains = @($domain)
    $drp = @($e.default_route_pools)[0]
    $drp.pool.name = $nPub
    if (-not (Get-Prop $e 'app_firewall')) { throw 'Reference LB has no app_firewall. Stopping.' }
    $e.app_firewall.name = "$($Plan.wafPolicy)"
    $chain = New-Object System.Collections.Generic.List[object]
    foreach ($p in @($Plan.externalChainBefore)) { $chain.Add((New-Ref $p $tenant)) }
    $chain.Add((New-Ref $nPol $tenant))
    $e.active_service_policies.policies = $chain.ToArray()
    $objs.Add([pscustomobject]@{ kind = 'http_loadbalancers'; name = $nExt; body = [pscustomobject]@{ metadata = (New-Meta $nExt $desc); spec = $e } })

    # 5f. internal LB
    if ($withInt) {
        $i = Copy-Obj $refIntSpec
        $i.domains = @($domain)
        $drpi = @($i.default_route_pools)[0]
        $drpi.pool.name = $nPriv
        $aw0 = @($i.advertise_custom.advertise_where)[0]
        $vs = Get-Prop $aw0 'virtual_site_with_vip'
        if (-not $vs) { throw 'Reference internal LB does not use virtual_site_with_vip. Stopping.' }
        $vs.ip = "$($Plan.internalVip)"
        $objs.Add([pscustomobject]@{ kind = 'http_loadbalancers'; name = $nInt; body = [pscustomobject]@{ metadata = (New-Meta $nInt $desc); spec = $i } })
    }

    # ---- 6. summary + request bodies ----
    $n = 0
    foreach ($o in $objs) { $n++; $o | Add-Member -NotePropertyName json -NotePropertyValue (Assert-Json $o.body "$($o.kind)/$($o.name)")
        $o.json | Set-Content -Path (Join-Path $OutDir ("proposed-{0:D2}-{1}-{2}.json" -f $n, $o.kind, $o.name)) -Encoding UTF8 }
    Write-Host ''
    Write-Host '[5] Objects that will be CREATED (in this order):'
    $n = 0; $objs | ForEach-Object { $n++; [pscustomobject]@{ '#' = $n; Kind = $_.kind; Name = $_.name } } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    Write-Host ("    El Al IPs      : {0}" -f ((@($Plan.ipPrefixSet.prefixes) | ForEach-Object { $_.prefix }) -join ', '))
    Write-Host ("    Allow-list     : {0} = {1}; default deny" -f $nPol, (@($Plan.servicePolicy.prefixSets) -join ' + '))
    Write-Host ("    External chain : {0}" -f ((@($Plan.externalChainBefore) + $nPol) -join ' > '))
    Write-Host ("    Origin         : {0}:{1}  SNI {2}  health check GET {3} expecting {4}" -f $Plan.origin.ip, $Plan.origin.port, $domain, $Plan.healthCheck.path, (@($Plan.healthCheck.expectedStatusCodes) -join ','))
    Write-Host ("    WAF            : {0} (monitoring) - move to a dedicated blocking policy later with Set-LbWafPolicy.ps1" -f $Plan.wafPolicy)
    Write-Host ("    Cert           : {0}" -f $certName)
    Write-Host '    DNS is NOT changed. Request bodies: proposed-*.json'
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to create the objects.'; return }

    # ---- 7. confirm + create ----
    $a = Read-Host "Type the service name ($svc) to create these objects, anything else to cancel"
    if ($a -ne $svc) { Write-Host 'Cancelled - nothing sent.'; return }
    $created = New-Object System.Collections.Generic.List[object]
    $createdFile = Join-Path $OutDir 'created.json'
    try {
        foreach ($o in $objs) {
            Write-Host ("[7] Creating {0} {1} ..." -f $o.kind, $o.name)
            Invoke-F5 POST "$api/$($o.kind)" $o.json | Out-Null
            $created.Add([pscustomobject]@{ kind = $o.kind; name = $o.name })
            ConvertTo-Json -InputObject @($created.ToArray()) -Depth 5 | Set-Content -Path $createdFile -Encoding UTF8
        }
    }
    catch {
        Write-Warning ("Creation stopped: {0}" -f $_.Exception.Message)
        if ($created.Count) {
            Write-Host 'Already created (nothing else was touched). To remove them:'
            Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\New-OriginService.ps1 -RollbackFrom `"{0}`" -Apply" -f $createdFile)
        }
        throw
    }

    # ---- 8. verify ----
    Start-Sleep -Seconds 5
    Write-Host '[8] Verifying ...'
    $ok = $true
    foreach ($o in $objs) {
        $g = Invoke-F5 GET "$api/$($o.kind)/$($o.name)" -Allow404
        if (-not $g) { Write-Warning "$($o.kind)/$($o.name) NOT found"; $ok = $false } else { Write-Host ("    found {0}/{1}" -f $o.kind, $o.name) }
    }
    foreach ($ln in @($nExt, $(if ($withInt) { $nInt }))) {
        if (-not $ln) { continue }
        $g = Invoke-F5 GET "$api/http_loadbalancers/$ln"
        Write-Host ("    LB {0}: state {1}, cert_state {2}, domains {3}" -f $ln, $g.spec.state, $g.spec.cert_state, (@($g.spec.domains) -join ','))
    }
    if ($ok) { Write-Host 'OK - all objects created. Traffic still goes to the old path until DNS is changed.' -ForegroundColor Green }
    Write-Host ''
    Write-Host 'Rollback if needed (deletes only what this run created):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\New-OriginService.ps1 -RollbackFrom `"{0}`" -Apply" -f $createdFile)
}
finally { Stop-Transcript | Out-Null }
