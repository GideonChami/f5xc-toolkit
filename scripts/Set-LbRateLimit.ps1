<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): sets the per-client rate limit on one HTTP LB.

.DESCRIPTION
  Default is DRY-RUN: reads the LB, saves a full LB backup, shows current vs new rate limit.
  Nothing is sent unless -Apply is given AND you type the LB name.

  Only the rate-limit choice on the LB changes (disable_rate_limit / rate_limit / api_rate_limit).
  WAF, exclusions, service policies, routes etc. are kept as they are.

  Safety:
    - full LB backup first
    - aborts if the LB changed between backup and apply (resource_version)
    - JSON sanity check (WAF, exclusions count and service-policy chain unchanged)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the previous rate-limit setting back (only that)

  Plan file format:
    { "loadBalancer": "<lb>",
      "rateLimit": { "rate_limiter": { "unit": "MINUTE", "total_number": 400, "burst_multiplier": 1, "period_multiplier": 1,
                                       "action_block": { "seconds": { "duration": 10 } } },
                     "no_ip_allowed_list": {}, "no_policies": {} } }

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbRateLimit.ps1 -PlanFile .\examples\rate-limit-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbRateLimit.ps1 -PlanFile .\examples\rate-limit-plan.example.json -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbRateLimit.ps1 -LoadBalancer app1-external-lb -RestoreFrom .\data\<run>\backup-before.json -Apply
#>
[CmdletBinding()]
param(
    [string]$PlanFile,
    [string]$LoadBalancer,
    [string]$RestoreFrom,
    [string]$Namespace,
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Root = Split-Path $here -Parent
foreach ($v in 'PlanFile', 'RestoreFrom') {
    $p = Get-Variable $v -ValueOnly
    if ($p -and -not (Test-Path $p) -and (Test-Path (Join-Path $Root $p))) { Set-Variable $v (Join-Path $Root $p) }
}
if (-not $PlanFile -and -not $RestoreFrom) { throw 'Give -PlanFile <json> or -LoadBalancer <lb> -RestoreFrom <backup-before.json>.' }
if ($PlanFile -and $RestoreFrom)          { throw 'Use either -PlanFile or -RestoreFrom, not both.' }
$Plan = $null
if ($PlanFile) {
    $Plan = Get-Content $PlanFile -Raw | ConvertFrom-Json
    if ($LoadBalancer -and $LoadBalancer -ne $Plan.loadBalancer) { throw "Plan is for $($Plan.loadBalancer), not $LoadBalancer" }
    $LoadBalancer = $Plan.loadBalancer
    $rl = $Plan.rateLimit.rate_limiter
    if (-not $rl) { throw 'Plan has no rateLimit.rate_limiter' }
    if (@('SECOND', 'MINUTE', 'HOUR') -notcontains "$($rl.unit)") { throw "rate_limiter.unit must be SECOND, MINUTE or HOUR (got '$($rl.unit)')" }
    if ([int]$rl.total_number -lt 1) { throw 'rate_limiter.total_number must be >= 1' }
}
if (-not $LoadBalancer) { throw '-LoadBalancer is required with -RestoreFrom' }

$Config = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
if (-not $Namespace) { $Namespace = $Config.defaultNamespace }
$BaseUrl = $Config.consoleUrl.TrimEnd('/')
$credFile = [Environment]::ExpandEnvironmentVariables($Config.credentialsPath)
if (-not (Test-Path $credFile)) { throw "Credential file not found: $credFile" }
$sec  = Import-Clixml $credFile
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try     { $Headers = @{ Authorization = 'APIToken ' + [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr); Accept = 'application/json' } }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

$lbPath = "/api/config/namespaces/$Namespace/http_loadbalancers/$LoadBalancer"
$RlKeys = @('disable_rate_limit', 'rate_limit', 'api_rate_limit')

function Invoke-F5([string]$Method, [string]$Path, [string]$Json) {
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
        if (-not $body -and $_.ErrorDetails) { $body = $_.ErrorDetails.Message }
        throw "$Method $Path failed (HTTP $code): $($_.Exception.Message) $body"
    }
}
function Get-Prop($o, [string]$n) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.$n }; return $null }
function Get-ReplaceForm($obj) {
    $rf = Get-Prop $obj 'replace_form'
    if (-not $rf -or -not (Get-Prop $rf 'spec')) { throw 'The API did not return a replace_form for this LB - stopping (no change made).' }
    return $rf
}
function Get-RlChoice($spec) {
    foreach ($k in $RlKeys) { if ($null -ne (Get-Prop $spec $k)) { return [pscustomobject]@{ Key = $k; Value = (Get-Prop $spec $k) } } }
    return [pscustomobject]@{ Key = '(none)'; Value = $null }
}
function Format-Rl($choice) {
    if ($choice.Key -ne 'rate_limit') { return $choice.Key }
    $r = Get-Prop $choice.Value 'rate_limiter'
    $act = Get-Prop $r 'action_block'
    $blk = if ($act) { "block $(Get-Prop (Get-Prop $act 'seconds') 'duration')s" } else { 'no block action' }
    $allow = if ($null -ne (Get-Prop $choice.Value 'no_ip_allowed_list')) { 'no IP allow list' } else { 'IP allow list set' }
    return ("rate_limit {0} per {1} per client (burst x{2}, period x{3}, {4}, {5})" -f $r.total_number, $r.unit, $r.burst_multiplier, $r.period_multiplier, $blk, $allow)
}
function Get-Fingerprint($spec) {
    $w = Get-Prop $spec 'app_firewall'
    $x = @(Get-Prop (Get-Prop (Get-Prop $spec 'waf_exclusion') 'waf_exclusion_inline_rules') 'rules' | Where-Object { $_ }).Count
    $p = @(Get-Prop (Get-Prop $spec 'active_service_policies') 'policies' | Where-Object { $_ } | ForEach-Object { $_.name }) -join '>'
    return ("waf={0}; exclusions={1}; policies={2}" -f $(if ($w) { $w.name } else { '(none)' }), $x, $p)
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'set' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-ratelimit-{0}-{1}_{2}_{3}" -f $mode, $LoadBalancer, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "LB       : $Namespace/$LoadBalancer"
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    # ---- 1. backup + current state ----
    $cur = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    $curRl = Get-RlChoice $form.spec
    $fp = Get-Fingerprint $form.spec
    Write-Host ("    Current rate limit: {0}" -f (Format-Rl $curRl))
    Write-Host ("    Kept as is       : {0}" -f $fp)
    Write-Host ''

    # ---- 2. target ----
    if ($RestoreFrom) {
        $bak = Get-ReplaceForm (Get-Content $RestoreFrom -Raw | ConvertFrom-Json)
        if ($bak.metadata.name -ne $LoadBalancer) { throw "Backup is for '$($bak.metadata.name)'." }
        $newRl = Get-RlChoice $bak.spec
        if ($newRl.Key -eq '(none)') { throw 'Backup has no rate-limit choice - nothing to restore.' }
    }
    else {
        $newRl = [pscustomobject]@{ Key = 'rate_limit'; Value = $Plan.rateLimit }
    }
    Write-Host ("[2] New rate limit: {0}" -f (Format-Rl $newRl))
    if (($curRl.Value | ConvertTo-Json -Depth 20 -Compress) -eq ($newRl.Value | ConvertTo-Json -Depth 20 -Compress) -and $curRl.Key -eq $newRl.Key) {
        Write-Host 'LB already has this rate-limit setting. No change.'; return
    }

    # ---- 3. build LB body ----
    $target = $form
    foreach ($k in $RlKeys) { if ($target.spec.PSObject.Properties[$k]) { $target.spec.PSObject.Properties.Remove($k) } }
    $target.spec | Add-Member -NotePropertyName $newRl.Key -NotePropertyValue $newRl.Value
    $json = $target | ConvertTo-Json -Depth 100
    $back = $json | ConvertFrom-Json
    $chk = Get-RlChoice $back.spec
    $set = @($RlKeys | Where-Object { $null -ne (Get-Prop $back.spec $_) })
    if ($chk.Key -ne $newRl.Key -or $set.Count -ne 1 -or (Get-Fingerprint $back.spec) -ne $fp) { throw 'JSON sanity check failed. Nothing sent.' }
    $json | Set-Content -Path (Join-Path $OutDir 'proposed-lb-replace.json') -Encoding UTF8
    Write-Host ("[3] LB rate limit: {0}  ->  {1}" -f $curRl.Key, $newRl.Key)
    Write-Host '    Request body: proposed-lb-replace.json (only the rate-limit field differs)'
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to make the change.'; return }

    # ---- 4. confirm + apply ----
    $answer = Read-Host "Type the LB name ($LoadBalancer) to apply the change, anything else to cancel"
    if ($answer -ne $LoadBalancer) { Write-Host 'Cancelled - nothing sent.'; return }
    $now = Invoke-F5 GET $lbPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "LB changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). LB NOT changed. Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 100 }
    Write-Host '[4] Updating LB rate limit (PUT replace) ...'
    Invoke-F5 PUT $lbPath $json | Out-Null

    # ---- 5. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-after.json') -Encoding UTF8
    $af = Get-ReplaceForm $after
    $aRl = Get-RlChoice $af.spec
    $afp = Get-Fingerprint $af.spec
    Write-Host ("[5] LB rate limit now: {0}" -f (Format-Rl $aRl))
    Write-Host ("    Kept as is        : {0}" -f $afp)
    if ($aRl.Key -eq $newRl.Key -and $afp -eq $fp) { Write-Host 'OK - rate limit set, WAF / exclusions / policies unchanged.' -ForegroundColor Green }
    else { Write-Warning 'Result does not match the plan - check the Console.' }
    Write-Host ''
    Write-Host 'Rollback if needed (puts the previous rate-limit setting back, nothing else):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbRateLimit.ps1 -LoadBalancer {0} -RestoreFrom `"{1}`" -Apply" -f $LoadBalancer, (Join-Path $OutDir 'backup-before.json'))
}
finally { Stop-Transcript | Out-Null }
