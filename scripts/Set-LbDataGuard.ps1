<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): removes the Data Guard rule from one or more HTTP LBs.

.DESCRIPTION
  Default is DRY-RUN: reads each LB, saves a full backup, shows the Data Guard rules it has and what would be
  removed. Nothing is sent unless -Apply is given AND you type the LB name.

  Safety:
    - full LB backup first; only spec.data_guard_rules changes (rules with a different name, e.g. skip rules, are kept)
    - before sending, the new body is compared to the backup: everything except data_guard_rules must be identical
    - an LB without the rule is skipped
    - aborts if the LB changed between backup and apply (resource_version)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the previous data_guard_rules back (only that field)

  Plan file format:
    { "removeRuleName": "global-dlp-protection",
      "loadBalancers": [ "lb-a", "lb-b" ] }

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbDataGuard.ps1 -PlanFile .\examples\data-guard-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbDataGuard.ps1 -PlanFile .\examples\data-guard-plan.example.json -LoadBalancer app1-external-lb -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbDataGuard.ps1 -LoadBalancer app1-external-lb -RestoreFrom .\data\<run>\<lb>\backup-before.json -Apply
#>
[CmdletBinding()]
param(
    [string]$PlanFile,
    [string]$LoadBalancer,
    [string]$RuleName,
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

$lbs = @()
if ($RestoreFrom) {
    if ($PlanFile)       { throw 'Use either -PlanFile or -RestoreFrom, not both.' }
    if (-not $LoadBalancer) { throw '-LoadBalancer is required with -RestoreFrom.' }
    $lbs = @($LoadBalancer)
}
elseif ($PlanFile) {
    $Plan = Get-Content $PlanFile -Raw | ConvertFrom-Json
    if (-not $RuleName) { $RuleName = "$($Plan.removeRuleName)" }
    $lbs = @(@($Plan.loadBalancers) | Where-Object { $_ })
    if ($LoadBalancer) {
        if ($lbs -notcontains $LoadBalancer) { throw "$LoadBalancer is not in the plan file." }
        $lbs = @($LoadBalancer)
    }
}
else { throw 'Give -PlanFile, or -LoadBalancer with -RestoreFrom.' }
if (-not $RestoreFrom -and -not $RuleName) { throw 'No rule name (removeRuleName in the plan, or -RuleName).' }
if (-not $lbs.Count) { throw 'No load balancers to process.' }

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
function Get-DgRules($spec) { return @(@(Get-Prop $spec 'data_guard_rules') | Where-Object { $_ }) }
function Get-DgLabel($r) {
    $kind = (($r.PSObject.Properties.Name | Where-Object { $_ -in 'apply_data_guard', 'skip_data_guard' }) -join '')
    return ("{0} [{1}]" -f $r.metadata.name, $kind)
}
# spec as JSON with data_guard_rules removed - used to prove nothing else changed
function Get-SpecWithoutDg($form) {
    $c = $form | ConvertTo-Json -Depth 100 | ConvertFrom-Json
    if ($c.spec.PSObject.Properties['data_guard_rules']) { $c.spec.PSObject.Properties.Remove('data_guard_rules') }
    if ($c.PSObject.Properties['resource_version']) { $c.PSObject.Properties.Remove('resource_version') }
    return ($c | ConvertTo-Json -Depth 100 -Compress)
}
function Set-DgRules($form, $rules) {
    $rules = @($rules | Where-Object { $_ })
    if ($form.spec.PSObject.Properties['data_guard_rules']) { $form.spec.PSObject.Properties.Remove('data_guard_rules') }
    if ($rules.Count) { $form.spec | Add-Member -NotePropertyName data_guard_rules -NotePropertyValue $rules }
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'remove' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-dataguard-{0}_{1}_{2}" -f $mode, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Process-Lb([string]$lb) {
    $lbPath = "$api/http_loadbalancers/$lb"
    $dir = Join-Path $OutDir $lb
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-Host ('=' * 72)
    Write-Host "LB: $Namespace/$lb"

    # ---- 1. backup + current state ----
    $cur = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $dir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: $lb\backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    if ($form.metadata.name -ne $lb) { throw "Unexpected LB name '$($form.metadata.name)'." }
    $old = @(Get-DgRules $form.spec)
    Write-Host ("    Data Guard rules now ({0}): {1}" -f $old.Count, (($old | ForEach-Object { Get-DgLabel $_ }) -join ', '))

    # ---- 2. target ----
    if ($RestoreFrom) {
        $bak = Get-ReplaceForm (Get-Content $RestoreFrom -Raw | ConvertFrom-Json)
        if ($bak.metadata.name -ne $lb) { throw "Backup is for '$($bak.metadata.name)', not $lb." }
        $new = @(Get-DgRules $bak.spec)
        if (-not $new.Count) { throw 'The backup has no data_guard_rules - nothing to restore.' }
    }
    else {
        $hit = @($old | Where-Object { $_.metadata.name -eq $RuleName })
        if (-not $hit.Count) { Write-Host "    Rule '$RuleName' is not on this LB - nothing to do."; return }
        $new = @($old | Where-Object { $_.metadata.name -ne $RuleName })
    }
    $oldL = @($old | ForEach-Object { $_.metadata.name })
    $newL = @($new | ForEach-Object { $_.metadata.name })
    $added   = @($newL | Where-Object { $oldL -notcontains $_ })
    $removed = @($oldL | Where-Object { $newL -notcontains $_ })
    if (-not $added.Count -and -not $removed.Count) { Write-Host '    Data Guard rules already match - nothing to do.'; return }
    Write-Host ("[2] Change: {0} -> {1} Data Guard rule(s)" -f $old.Count, $new.Count)
    foreach ($a in $added)   { Write-Host ("      + {0}" -f $a) -ForegroundColor Green }
    foreach ($r in $removed) { Write-Host ("      - {0}" -f $r) -ForegroundColor Yellow }
    if ($new.Count) { Write-Host ("    Remaining: {0}" -f (($new | ForEach-Object { Get-DgLabel $_ }) -join ', ')) }

    # ---- 3. body ----
    $before = Get-SpecWithoutDg $form
    $target = $form
    Set-DgRules $target $new
    $json = $target | ConvertTo-Json -Depth 100
    $back = $json | ConvertFrom-Json
    $backNames = @(Get-DgRules $back.spec | ForEach-Object { $_.metadata.name })
    if ((($backNames | Sort-Object) -join ',') -ne (($newL | Sort-Object) -join ',') -or $back.metadata.name -ne $lb) { throw 'JSON sanity check failed (data_guard_rules). Nothing sent.' }
    if ((Get-SpecWithoutDg $back) -ne $before) { throw 'JSON sanity check failed: something other than data_guard_rules differs from the backup. Nothing sent.' }
    $json | Set-Content -Path (Join-Path $dir 'proposed-lb-replace.json') -Encoding UTF8
    Write-Host "[3] Request body: $lb\proposed-lb-replace.json (only data_guard_rules differs - verified)"
    if (-not $Apply) { Write-Host '    DRY-RUN - nothing was sent to F5.'; return }

    # ---- 4. confirm + apply ----
    $answer = Read-Host "Type the LB name ($lb) to apply the change, anything else to skip this LB"
    if ($answer -ne $lb) { Write-Host 'Skipped - nothing sent for this LB.'; return }
    $now = Invoke-F5 GET $lbPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "LB changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). LB NOT changed. Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 100 }
    Write-Host '[4] Updating LB (PUT replace) ...'
    Invoke-F5 PUT $lbPath $json | Out-Null

    # ---- 5. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $dir 'backup-after.json') -Encoding UTF8
    $af = Get-ReplaceForm $after
    $afterL = @(Get-DgRules $af.spec | ForEach-Object { $_.metadata.name })
    Write-Host ("[5] Data Guard rules now ({0}): {1}" -f $afterL.Count, ($afterL -join ', '))
    $same = ((Get-SpecWithoutDg $af) -eq $before)
    if ((($afterL | Sort-Object) -join ',') -eq (($newL | Sort-Object) -join ',') -and $same) { Write-Host 'OK - Data Guard matches the plan, rest of the LB unchanged.' -ForegroundColor Green }
    else { Write-Warning ("Result does not match the plan (rules match: {0}, rest of LB unchanged: {1}) - check the Console." -f ((($afterL | Sort-Object) -join ',') -eq (($newL | Sort-Object) -join ','), $same)) }
    Write-Host 'Rollback if needed (puts the previous Data Guard rules back, nothing else):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-LbDataGuard.ps1 -LoadBalancer {0} -RestoreFrom `"{1}`" -Apply" -f $lb, (Join-Path $dir 'backup-before.json'))
}

Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "LBs      : $($lbs -join ', ')"
    if (-not $RestoreFrom) { Write-Host "Remove   : Data Guard rule '$RuleName'" }
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''
    foreach ($l in $lbs) { Process-Lb $l }
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply (and -LoadBalancer <name> to do one LB at a time).' }
}
finally { Stop-Transcript | Out-Null }
