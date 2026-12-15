<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): attaches a WAF (app_firewall) policy to one HTTP LB,
  creating that WAF policy first if it does not exist yet.

.DESCRIPTION
  Default is DRY-RUN: reads the LB and WAF, saves a full LB backup, shows current vs new WAF.
  Nothing is sent unless -Apply is given AND you type the LB name.

  Safety:
    - full LB backup first; only spec.app_firewall changes on the LB (WAF exclusions, policies etc. kept)
    - existing WAF policies are never modified; if the target name exists with different settings -> stop
    - stops if routes override the WAF (route-level app_firewall / disable_waf)
    - aborts if the LB changed between backup and apply (resource_version)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the previous WAF back (only that field)

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbWafPolicy.ps1 -PlanFile .\examples\waf-policy-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbWafPolicy.ps1 -PlanFile .\examples\waf-policy-plan.example.json -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbWafPolicy.ps1 -LoadBalancer app1-external-lb -RestoreFrom .\data\<run>\backup-before.json -Apply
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

$api    = "/api/config/namespaces/$Namespace"
$lbPath = "$api/http_loadbalancers/$LoadBalancer"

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
function Get-ReplaceForm($obj) {
    $rf = Get-Prop $obj 'replace_form'
    if (-not $rf -or -not (Get-Prop $rf 'spec')) { throw 'The API did not return a replace_form for this LB - stopping (no change made).' }
    return $rf
}
function Get-WafRef($spec) {
    if ($null -ne (Get-Prop $spec 'disable_waf')) { return $null }
    return (Get-Prop $spec 'app_firewall')
}
function Get-WafInfo([string]$ns, [string]$name) {
    $w = Invoke-F5 GET "/api/config/namespaces/$ns/app_firewalls/$name" -Allow404
    if (-not $w) { return $null }
    $mode = if ($null -ne (Get-Prop $w.spec 'blocking')) { 'BLOCKING' } elseif ($null -ne (Get-Prop $w.spec 'monitoring')) { 'monitoring' } else { '(unknown)' }
    $keys = @($w.spec.PSObject.Properties | Where-Object { $null -ne $_.Value } | ForEach-Object { $_.Name } | Sort-Object)
    [pscustomobject]@{ Name = $name; Namespace = $ns; Mode = $mode; Keys = ($keys -join ','); Obj = $w }
}
function Get-RouteWafOverrides($spec) {
    $out = @(); $i = 0
    foreach ($rt in @(Get-Prop $spec 'routes' | Where-Object { $_ })) {
        $i++
        foreach ($p in $rt.PSObject.Properties) {
            $ao = Get-Prop $p.Value 'advanced_options'
            if (-not $ao) { continue }
            if (Get-Prop $ao 'app_firewall')                 { $out += "route$($i): app_firewall=$($ao.app_firewall.name)" }
            elseif ($null -ne (Get-Prop $ao 'disable_waf'))  { $out += "route$($i): WAF DISABLED" }
        }
    }
    return $out
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'set' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-waf-{0}-{1}_{2}_{3}" -f $mode, $LoadBalancer, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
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
    $curRef = Get-WafRef $form.spec
    if ($curRef) {
        $cns = Get-Prop $curRef 'namespace'; if (-not $cns) { $cns = $Namespace }
        $ci = Get-WafInfo $cns $curRef.name
        Write-Host ("    Current WAF : {0}/{1} = {2}" -f $cns, $curRef.name, $(if ($ci) { $ci.Mode } else { '(not found)' }))
    } else { Write-Host '    Current WAF : (none / disabled)' }
    $excl = @(Get-Prop (Get-Prop (Get-Prop $form.spec 'waf_exclusion') 'waf_exclusion_inline_rules') 'rules' | Where-Object { $_ })
    Write-Host ("    WAF exclusion rules on LB: {0} ({1})" -f $excl.Count, (($excl | ForEach-Object { $_.metadata.name }) -join ', '))
    $ov = @(Get-RouteWafOverrides $form.spec)
    if ($ov.Count) { throw "Routes override the WAF: $($ov -join '; '). Handle these first. Stopping." }
    Write-Host '    Route-level WAF overrides: none'
    Write-Host ''

    # ---- 2. target ----
    $createWaf = $null
    if ($RestoreFrom) {
        $bak = Get-ReplaceForm (Get-Content $RestoreFrom -Raw | ConvertFrom-Json)
        if ($bak.metadata.name -ne $LoadBalancer) { throw "Backup is for '$($bak.metadata.name)'." }
        $newRef = Get-WafRef $bak.spec
        if (-not $newRef) { throw 'Backup has no app_firewall - restore of a disabled WAF is not handled here.' }
        $tns = Get-Prop $newRef 'namespace'; if (-not $tns) { $tns = $Namespace }
        $ti = Get-WafInfo $tns $newRef.name
        if (-not $ti) { throw "WAF $tns/$($newRef.name) from the backup does not exist any more." }
        Write-Host ("[2] Restore WAF to: {0}/{1} = {2}" -f $tns, $newRef.name, $ti.Mode)
        $targetName = $newRef.name; $targetNs = $tns
    }
    else {
        $aw = $Plan.appFirewall
        $targetName = $aw.name; $targetNs = $Namespace
        $wantKeys = @($aw.spec.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object) -join ','
        $ex = Get-WafInfo $Namespace $aw.name
        if ($ex) {
            if ($ex.Keys -ne $wantKeys) { throw "WAF $($aw.name) already exists with different settings ($($ex.Keys)). Stopping." }
            Write-Host "[2] WAF $($aw.name) exists with the same settings ($($ex.Mode)) - reused."
        }
        else {
            $createWaf = [pscustomobject]@{ metadata = [pscustomobject]@{ name = $aw.name; namespace = $Namespace; description = "$($aw.description)" }; spec = $aw.spec }
            Write-Host "[2] Will CREATE app_firewall $($aw.name):"
            Write-Host ("      settings: {0}" -f $wantKeys)
        }
        $newRef = $null
    }
    if ($curRef -and $curRef.name -eq $targetName) { Write-Host 'LB already uses this WAF. No change.'; return }

    # ---- 3. build LB body ----
    $tenant = Get-Prop $curRef 'tenant'
    $ref = [pscustomobject]@{ namespace = $targetNs; name = $targetName }
    if ($tenant) { $ref | Add-Member -NotePropertyName tenant -NotePropertyValue $tenant }
    $target = $form
    if ($null -ne (Get-Prop $target.spec 'disable_waf')) { $target.spec.PSObject.Properties.Remove('disable_waf') }
    if (Get-Prop $target.spec 'app_firewall') { $target.spec.app_firewall = $ref } else { $target.spec | Add-Member -NotePropertyName app_firewall -NotePropertyValue $ref }
    $json = $target | ConvertTo-Json -Depth 100
    $back = $json | ConvertFrom-Json
    if ($back.spec.app_firewall.name -ne $targetName -or @(Get-Prop (Get-Prop (Get-Prop $back.spec 'waf_exclusion') 'waf_exclusion_inline_rules') 'rules' | Where-Object { $_ }).Count -ne $excl.Count) { throw 'JSON sanity check failed. Nothing sent.' }
    $json | Set-Content -Path (Join-Path $OutDir 'proposed-lb-replace.json') -Encoding UTF8
    if ($createWaf) { $createWaf | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutDir 'proposed-app-firewall.json') -Encoding UTF8 }
    Write-Host ("[3] LB app_firewall: {0} -> {1}/{2}" -f $(if ($curRef) { $curRef.name } else { '(none)' }), $targetNs, $targetName)
    Write-Host '    Request bodies: proposed-lb-replace.json (only app_firewall differs), proposed-app-firewall.json'
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to make the change.'; return }

    # ---- 4. confirm + apply ----
    $answer = Read-Host "Type the LB name ($LoadBalancer) to apply the change, anything else to cancel"
    if ($answer -ne $LoadBalancer) { Write-Host 'Cancelled - nothing sent.'; return }
    if ($createWaf) {
        Write-Host "[4] Creating app_firewall $targetName ..."
        Invoke-F5 POST "$api/app_firewalls" ($createWaf | ConvertTo-Json -Depth 20) | Out-Null
        $chk = Get-WafInfo $Namespace $targetName
        Write-Host ("    Created: {0} = {1}" -f $targetName, $chk.Mode)
    }
    $now = Invoke-F5 GET $lbPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "LB changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). LB NOT changed. Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 100 }
    Write-Host '[4] Updating LB WAF (PUT replace) ...'
    Invoke-F5 PUT $lbPath $json | Out-Null

    # ---- 5. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-after.json') -Encoding UTF8
    $af = Get-ReplaceForm $after
    $aref = Get-WafRef $af.spec
    $ai = if ($aref) { Get-WafInfo $targetNs $aref.name } else { $null }
    $aex = @(Get-Prop (Get-Prop (Get-Prop $af.spec 'waf_exclusion') 'waf_exclusion_inline_rules') 'rules' | Where-Object { $_ }).Count
    Write-Host ("[5] LB WAF now: {0} = {1}; WAF exclusion rules: {2}" -f $(if ($aref) { $aref.name } else { '(none)' }), $(if ($ai) { $ai.Mode } else { '' }), $aex)
    if ($aref -and $aref.name -eq $targetName -and $aex -eq $excl.Count) { Write-Host 'OK - LB uses the new WAF, exclusions intact.' -ForegroundColor Green }
    else { Write-Warning 'Result does not match the plan - check the Console.' }
    Write-Host ''
    Write-Host 'Rollback if needed (puts the previous WAF back, nothing else):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbWafPolicy.ps1 -LoadBalancer {0} -RestoreFrom `"{1}`" -Apply" -f $LoadBalancer, (Join-Path $OutDir 'backup-before.json'))
}
finally { Stop-Transcript | Out-Null }
