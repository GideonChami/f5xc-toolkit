<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): sets the service policy chain of one HTTP LB,
  creating one new IP prefix set + one new allow-list service policy if they do not exist yet.

.DESCRIPTION
  Default is DRY-RUN: reads everything, saves a full LB backup, shows old vs new chain and the objects
  that would be created. Nothing is sent to F5 unless -Apply is given AND you type the LB name.

  Safety:
    - full LB backup first (backup-before.json); only active_service_policies changes on the LB
    - existing policies / prefix sets are never modified or deleted (detach only)
    - if the new prefix set / policy already exist with different content -> stop
    - every policy in the new chain must exist; the LAST one must end in deny
    - aborts if the LB changed between backup and apply (resource_version)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the old chain back

  Chain-only plan (no ipPrefixSet / servicePolicy): only attaches / reorders EXISTING policies.
    { "loadBalancer": "<lb>", "expectCurrentChain": ["old-1"], "keepAllExisting": true,
      "chain": ["allow-monitoring-ip", "old-1"] }
    expectCurrentChain - stop if the live chain differs from this (protects against changes since the plan was written)
    keepAllExisting    - stop if the new chain would detach any policy that is attached today

  Windows PowerShell 5.1. Uses config.json and the DPAPI token like Invoke-F5Audit.ps1.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbServicePolicies.ps1 -PlanFile .\examples\service-policy-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbServicePolicies.ps1 -PlanFile .\examples\service-policy-plan.example.json -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbServicePolicies.ps1 -LoadBalancer app1-external-lb -RestoreFrom .\data\<run>\backup-before.json -Apply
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
function Get-Chain($spec) {
    $asp = Get-Prop $spec 'active_service_policies'
    if (-not $asp) {
        $kinds = @('service_policies_from_namespace', 'no_service_policies') | Where-Object { $null -ne (Get-Prop $spec $_) }
        throw "LB does not use an explicit policy list (has: $($kinds -join ',')). Not handled by this script."
    }
    return @(@(Get-Prop $asp 'policies') | Where-Object { $_ })
}
function Get-PolicyInfo([string]$name) {
    $p = Invoke-F5 GET "$api/service_policys/$name" -Allow404
    if (-not $p) { return $null }
    $al = Get-Prop $p.spec 'allow_list'; $dl = Get-Prop $p.spec 'deny_list'
    $lst = if ($al) { $al } elseif ($dl) { $dl } else { $null }
    $def = 'rules'
    if ($lst) {
        if ($null -ne (Get-Prop $lst 'default_action_next_policy')) { $def = 'next_policy' }
        elseif ($null -ne (Get-Prop $lst 'default_action_deny'))    { $def = 'deny' }
        elseif ($null -ne (Get-Prop $lst 'default_action_allow'))   { $def = 'allow' }
    }
    $sets = @(@(Get-Prop $lst 'ip_prefix_set') | Where-Object { $_ } | ForEach-Object { $_.name })
    $pl = Get-Prop $lst 'prefix_list'
    $pfx = @(@(Get-Prop $pl 'prefixes') | Where-Object { $_ })
    $ctry = @(@(Get-Prop $lst 'country_list') | Where-Object { $_ })
    [pscustomobject]@{ Name = $name; Type = $(if ($al) { 'allow_list' } elseif ($dl) { 'deny_list' } else { 'rules' }); Default = $def
        Sets = ($sets -join ','); Prefixes = ($pfx -join ','); Countries = $ctry.Count; Obj = $p }
}
function Show-Chain($names, [string]$title) {
    Write-Host $title
    $i = 0
    $rows = foreach ($n in $names) { $i++; $pi = Get-PolicyInfo $n
        if (-not $pi) { [pscustomobject]@{ '#' = $i; Policy = $n; Type = '(MISSING)'; Default = ''; Content = '' } }
        else {
            $c = @(); if ($pi.Sets) { $c += "sets: $($pi.Sets)" }; if ($pi.Prefixes) { $c += "prefixes: $($pi.Prefixes)" }; if ($pi.Countries) { $c += "$($pi.Countries) countries" }
            [pscustomobject]@{ '#' = $i; Policy = $n; Type = $pi.Type; Default = $pi.Default; Content = ($c -join ' | ') } } }
    $rows | Format-Table -AutoSize -Wrap | Out-String -Width 300 | Write-Host
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'set' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-svcpol-{0}-{1}_{2}_{3}" -f $mode, $LoadBalancer, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "LB       : $Namespace/$LoadBalancer"
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    # ---- 1. backup ----
    $cur = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    $oldRefs = Get-Chain $form.spec
    $oldNames = @($oldRefs | ForEach-Object { $_.name })
    $tenant = (@($oldRefs | Where-Object { Get-Prop $_ 'tenant' }) | Select-Object -First 1).tenant
    Show-Chain $oldNames '    Current chain:'

    $createSet = $null; $createPol = $null
    if ($RestoreFrom) {
        $bak = Get-Content $RestoreFrom -Raw | ConvertFrom-Json
        $target = Get-ReplaceForm $bak
        if ($target.metadata.name -ne $LoadBalancer) { throw "Backup is for '$($target.metadata.name)'." }
        $newNames = @((Get-Chain $target.spec) | ForEach-Object { $_.name })
    }
    elseif (-not (Get-Prop $Plan 'ipPrefixSet') -and -not (Get-Prop $Plan 'servicePolicy')) {
        # ---- 2. chain-only plan: attach / reorder EXISTING policies, nothing is created ----
        Write-Host '[2] Chain-only plan - no prefix set or service policy will be created.'
        $newNames = @(@($Plan.chain) | ForEach-Object { "$_" })
        if ((Get-Prop $Plan 'expectCurrentChain')) {
            $exp = @(@($Plan.expectCurrentChain) | ForEach-Object { "$_" })
            if (($exp -join ',') -ne ($oldNames -join ',')) { throw "Current chain ($($oldNames -join ' > ')) is not the expected one ($($exp -join ' > ')). LB changed since the plan was written - stopping." }
            Write-Host '    Current chain matches expectCurrentChain in the plan.'
        }
        $keep = @($oldNames | Where-Object { $newNames -notcontains $_ })
        if ($keep.Count -and (Get-Prop $Plan 'keepAllExisting')) { throw "Plan would detach $($keep -join ', ') but keepAllExisting is set. Stopping." }
    }
    elseif (-not (Get-Prop $Plan 'ipPrefixSet') -or -not (Get-Prop $Plan 'servicePolicy')) {
        throw 'Plan must have both ipPrefixSet and servicePolicy, or neither (chain-only). Stopping.'
    }
    else {
        # ---- 2. objects to create (or reuse if identical) ----
        $ps = $Plan.ipPrefixSet; $sp = $Plan.servicePolicy
        $want = @(@($ps.prefixes) | ForEach-Object { $_.prefix } | Sort-Object)
        $exSet = Invoke-F5 GET "$api/ip_prefix_sets/$($ps.name)" -Allow404
        if ($exSet) {
            $have = @(@(Get-Prop $exSet.spec 'ipv4_prefixes') | Where-Object { $_ } | ForEach-Object { $_.ipv4_prefix })
            if (-not $have.Count) { $have = @(@(Get-Prop $exSet.spec 'prefix') | Where-Object { $_ }) }
            $have = @($have | Sort-Object)
            if (($have -join ',') -ne ($want -join ',')) { throw "IP prefix set $($ps.name) already exists with different prefixes ($($have -join ', ')). Stopping." }
            Write-Host "[2] IP prefix set $($ps.name) exists with the same prefixes - reused."
        }
        else {
            $pl = New-Object System.Collections.Generic.List[object]
            foreach ($x in @($ps.prefixes)) { $pl.Add([pscustomobject]@{ ipv4_prefix = $x.prefix; description = "$($x.description)" }) }
            $createSet = [pscustomobject]@{ metadata = [pscustomobject]@{ name = $ps.name; namespace = $Namespace; description = "$($ps.description)" }
                                            spec = [pscustomobject]@{ ipv4_prefixes = $pl.ToArray() } }
            Write-Host "[2] Will CREATE ip_prefix_set $($ps.name):"
            @($ps.prefixes) | Format-Table prefix, description -AutoSize | Out-String -Width 200 | Write-Host
        }
        $exPol = Get-PolicyInfo $sp.name
        if ($exPol) {
            if ($exPol.Type -ne 'allow_list' -or $exPol.Default -ne 'next_policy' -or $exPol.Sets -ne $ps.name -or $exPol.Prefixes) {
                throw "Service policy $($sp.name) already exists but is not 'allow_list: $($ps.name), default next_policy'. Stopping."
            }
            Write-Host "    Service policy $($sp.name) exists with the expected content - reused."
        }
        else {
            $setRef = [pscustomobject]@{ namespace = $Namespace; name = $ps.name }
            if ($tenant) { $setRef | Add-Member -NotePropertyName tenant -NotePropertyValue $tenant }
            $createPol = [pscustomobject]@{
                metadata = [pscustomobject]@{ name = $sp.name; namespace = $Namespace; description = "$($sp.description)" }
                spec = [pscustomobject]@{ algo = 'FIRST_MATCH'; any_server = [pscustomobject]@{}
                        allow_list = [pscustomobject]@{ ip_prefix_set = @(, $setRef); default_action_next_policy = [pscustomobject]@{} } } }
            Write-Host "    Will CREATE service_policy $($sp.name): allow_list -> ip_prefix_set $($ps.name), default = next policy"
        }
        $newNames = @(@($Plan.chain) | ForEach-Object { "$_" })
    }

    # ---- 3. validate new chain ----
    Write-Host ''
    $missing = @($newNames | Where-Object { $n = $_; -not ((Get-PolicyInfo $n) -or ($createPol -and $createPol.metadata.name -eq $n)) })
    if ($missing.Count) { throw "Policies not found: $($missing -join ', '). Stopping." }
    $last = Get-PolicyInfo $newNames[-1]
    if (-not $last -or $last.Default -ne 'deny') { throw "Last policy in the new chain ($($newNames[-1])) must end with default deny. Stopping." }
    $removed = @($oldNames | Where-Object { $newNames -notcontains $_ })
    $added   = @($newNames | Where-Object { $oldNames -notcontains $_ })
    foreach ($n in @($added | Where-Object { $_ -ne $newNames[-1] })) {
        if ($createPol -and $createPol.metadata.name -eq $n) { continue }
        $ai = Get-PolicyInfo $n
        if ($ai.Default -ne 'next_policy') { throw "Policy $n is added before the last policy but its default is '$($ai.Default)', not next_policy - it would shadow the rest of the chain. Stopping." }
        $c = @(); if ($ai.Sets) { $c += "sets: $($ai.Sets)" }; if ($ai.Prefixes) { $c += "prefixes: $($ai.Prefixes)" }
        Write-Host ("    Added policy {0}: {1}, default next_policy, {2}" -f $n, $ai.Type, ($c -join ' | '))
    }
    Write-Host '[3] New chain:'
    $i = 0; foreach ($n in $newNames) { $i++; Write-Host ("     {0,2}. {1}{2}" -f $i, $n, $(if ($added -contains $n) { '   (NEW on this LB)' } else { '' })) }
    Write-Host ("    Detached from this LB (objects are NOT deleted): {0}" -f $(if ($removed.Count) { $removed -join ', ' } else { '(none)' }))
    if (($oldNames -join ',') -eq ($newNames -join ',')) { Write-Host 'Chain already as requested. No change.'; return }

    # ---- 4. build LB body ----
    $refs = New-Object System.Collections.Generic.List[object]
    foreach ($n in $newNames) {
        $r = [pscustomobject]@{ namespace = $Namespace; name = $n }
        if ($tenant) { $r | Add-Member -NotePropertyName tenant -NotePropertyValue $tenant }
        $refs.Add($r)
    }
    $target = $form
    $target.spec.active_service_policies.policies = $refs.ToArray()
    $json = $target | ConvertTo-Json -Depth 100
    $back = $json | ConvertFrom-Json
    if (@($back.spec.active_service_policies.policies).Count -ne $newNames.Count -or $json -match '"Count"\s*:\s*\d+\s*[,}]') { throw 'JSON sanity check failed. Nothing sent.' }
    $json | Set-Content -Path (Join-Path $OutDir 'proposed-lb-replace.json') -Encoding UTF8
    if ($createSet) { $createSet | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutDir 'proposed-ip-prefix-set.json') -Encoding UTF8 }
    if ($createPol) { $createPol | ConvertTo-Json -Depth 20 | Set-Content -Path (Join-Path $OutDir 'proposed-service-policy.json') -Encoding UTF8 }
    Write-Host '    Request bodies: proposed-lb-replace.json (only active_service_policies differs), proposed-*.json'
    Write-Host ''

    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to make the change.'; return }

    # ---- 5. confirm + apply ----
    $answer = Read-Host "Type the LB name ($LoadBalancer) to apply the change, anything else to cancel"
    if ($answer -ne $LoadBalancer) { Write-Host 'Cancelled - nothing sent.'; return }

    if ($createSet) { Write-Host "[5] Creating ip_prefix_set $($createSet.metadata.name) ..."; Invoke-F5 POST "$api/ip_prefix_sets" ($createSet | ConvertTo-Json -Depth 20) | Out-Null }
    if ($createPol) { Write-Host "[5] Creating service_policy $($createPol.metadata.name) ..."; Invoke-F5 POST "$api/service_policys" ($createPol | ConvertTo-Json -Depth 20) | Out-Null }

    $now = Invoke-F5 GET $lbPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "LB changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). LB NOT changed (new objects, if created, are unattached). Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 100 }
    Write-Host '[5] Updating LB service policy chain (PUT replace) ...'
    Invoke-F5 PUT $lbPath $json | Out-Null

    # ---- 6. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-after.json') -Encoding UTF8
    $afterNames = @((Get-Chain (Get-ReplaceForm $after).spec) | ForEach-Object { $_.name })
    Show-Chain $afterNames '[6] Chain on the LB now:'
    if (($afterNames -join ',') -eq ($newNames -join ',')) { Write-Host 'OK - chain matches the plan.' -ForegroundColor Green }
    else { Write-Warning 'Chain on the LB does not match the plan - check the Console.' }
    Write-Host ''
    Write-Host 'Rollback if needed (restores the old chain; created objects stay, unattached):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbServicePolicies.ps1 -LoadBalancer {0} -RestoreFrom `"{1}`" -Apply" -f $LoadBalancer, (Join-Path $OutDir 'backup-before.json'))
}
finally { Stop-Transcript | Out-Null }
