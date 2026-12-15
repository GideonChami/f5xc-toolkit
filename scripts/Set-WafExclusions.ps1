<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): adds inline WAF exclusion rules to one HTTP LB.

.DESCRIPTION
  Default is DRY-RUN: reads the LB, saves a full backup, builds the new config and shows the diff.
  Nothing is sent to F5 unless -Apply is given AND you type the LB name to confirm.

  Safety:
    - backup of the full LB object before anything else (backup-before.json)
    - uses the API "replace form" of the LB, so only waf_exclusion rules change
    - rules that already exist by name are skipped (re-running is safe)
    - aborts if the LB changed between backup and apply (resource_version check)
    - aborts if the LB uses a shared WAF exclusion POLICY object (would affect other LBs)
    - verifies after the change and writes backup-after.json
    - -RestoreFrom <backup-before.json> puts the old config back (also dry-run unless -Apply)

  Windows PowerShell 5.1. Uses the same config.json and DPAPI token as Invoke-F5Audit.ps1.

.EXAMPLE
  # 1. dry-run (no change)
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RulesFile .\examples\waf-exclusions.example.json
.EXAMPLE
  # 2. apply (asks to type the LB name)
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RulesFile .\examples\waf-exclusions.example.json -Apply
  # update rules that already exist (same names); order becomes the rules-file order
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RulesFile .\examples\waf-exclusions.example.json -ReplaceExisting
.EXAMPLE
  # rollback
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RestoreFrom .\data\<run>\backup-before.json -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LoadBalancer,
    [string]$RulesFile,
    [string]$RestoreFrom,
    [string]$Namespace,
    [switch]$Apply,
    [switch]$ReplaceExisting   # replace rules that already exist by name; final order follows the rules file
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Root = Split-Path $here -Parent
foreach ($v in 'RulesFile', 'RestoreFrom') {
    $p = Get-Variable $v -ValueOnly
    if ($p -and -not (Test-Path $p) -and (Test-Path (Join-Path $Root $p))) { Set-Variable $v (Join-Path $Root $p) }
}
if (-not $RulesFile -and -not $RestoreFrom) { throw 'Give -RulesFile <json> (add rules) or -RestoreFrom <backup-before.json> (rollback).' }
if ($RulesFile -and $RestoreFrom)          { throw 'Use either -RulesFile or -RestoreFrom, not both.' }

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

function Get-InlineRules($spec) {
    $wx = Get-Prop $spec 'waf_exclusion'
    if ($wx -and (Get-Prop $wx 'waf_exclusion_policy')) {
        throw "LB uses WAF exclusion POLICY '$($wx.waf_exclusion_policy.name)' (shared object). Not changing it from here."
    }
    if (@(Get-Prop $spec 'waf_exclusion_rules' | Where-Object { $_ }).Count -gt 0) {
        Write-Warning 'LB also has legacy waf_exclusion_rules - they are kept as they are.'
    }
    $inl = if ($wx) { Get-Prop $wx 'waf_exclusion_inline_rules' } else { $null }
    return @(Get-Prop $inl 'rules' | Where-Object { $_ })
}

function Show-Rules($rules, [string]$title) {
    Write-Host $title
    $rows = foreach ($r in $rules) {
        $dom  = if (Get-Prop $r 'exact_value') { $r.exact_value } elseif (Get-Prop $r 'suffix_value') { '*.' + $r.suffix_value } else { 'any' }
        $path = if (Get-Prop $r 'path_regex') { 'regex ' + $r.path_regex } elseif (Get-Prop $r 'path_prefix') { 'prefix ' + $r.path_prefix } else { 'any' }
        $dc   = Get-Prop $r 'app_firewall_detection_control'
        $ex = @()
        foreach ($x in @(Get-Prop $dc 'exclude_signature_contexts'   | Where-Object { $_ })) { $ex += "sig $($x.signature_id) $($x.context) $($x.context_name)".Trim() }
        foreach ($x in @(Get-Prop $dc 'exclude_violation_contexts'   | Where-Object { $_ })) { $ex += "viol $($x.exclude_violation) $($x.context) $($x.context_name)".Trim() }
        foreach ($x in @(Get-Prop $dc 'exclude_attack_type_contexts' | Where-Object { $_ })) { $ex += "attack $($x.exclude_attack_type) $($x.context) $($x.context_name)".Trim() }
        foreach ($x in @(Get-Prop $dc 'exclude_bot_name_contexts'    | Where-Object { $_ })) { $ex += "bot $($x.bot_name)" }
        if ($null -ne (Get-Prop $r 'waf_skip_processing')) { $ex += 'SKIP WAF PROCESSING' }
        [pscustomobject]@{ Name = $r.metadata.name; Domain = $dom; Path = $path; Methods = (@($r.methods) -join ','); Excludes = ($ex -join ' ; ') }
    }
    if ($rows) { $rows | Format-Table -AutoSize -Wrap | Out-String -Width 300 | Write-Host } else { Write-Host '  (none)'; Write-Host '' }
}

function Test-Json([string]$json, [int]$expectRules) {
    # Catch the PS 5.1 array-wrapping bug ({"value":[...],"Count":n}) before sending
    $back = $json | ConvertFrom-Json
    $r = @(Get-InlineRules $back.spec)
    if ($r.Count -ne $expectRules) { throw "JSON sanity check failed: expected $expectRules rules, got $($r.Count). Nothing sent." }
    if ($json -match '"Count"\s*:\s*\d+\s*[,}]' -and $json -match '"value"\s*:\s*\[') { throw 'JSON sanity check failed (array wrapper detected). Nothing sent.' }
}

# ---- run folder ----
$mode  = if ($RestoreFrom) { 'restore' } else { 'add' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-wafexcl-{0}-{1}_{2}_{3}" -f $mode, $LoadBalancer, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "LB       : $Namespace/$LoadBalancer"
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    # ---- 1. read + backup ----
    $cur = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    $existing = Get-InlineRules $form.spec
    Show-Rules $existing '    Current inline WAF exclusion rules:'

    # ---- 2. build target ----
    if ($RestoreFrom) {
        $bak = Get-Content $RestoreFrom -Raw | ConvertFrom-Json
        $target = Get-ReplaceForm $bak
        if ($target.metadata.name -ne $LoadBalancer) { throw "Backup is for '$($target.metadata.name)', not '$LoadBalancer'." }
        $final = Get-InlineRules $target.spec
        Show-Rules $final '[2] Rules after RESTORE (from backup):'
    }
    else {
        # PS 5.1: ConvertFrom-Json emits a top-level JSON array as ONE object - unroll it explicitly
        $new = @((Get-Content $RulesFile -Raw | ConvertFrom-Json) | ForEach-Object { $_ })
        $names = @{}
        foreach ($r in $new) {
            $n = $r.metadata.name
            if (-not $n) { throw 'Every rule in the rules file needs metadata.name' }
            if ($names.ContainsKey($n)) { throw "Duplicate rule name in rules file: $n" }
            $names[$n] = $true
            if (-not (Get-Prop $r 'app_firewall_detection_control') -and $null -eq (Get-Prop $r 'waf_skip_processing')) { throw "Rule $n has no app_firewall_detection_control" }
        }
        $idx = @{}; for ($i = 0; $i -lt $existing.Count; $i++) { $idx[$existing[$i].metadata.name] = $i }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($r in $existing) { $list.Add($r) }
        $toAdd = New-Object System.Collections.Generic.List[object]
        $toRep = New-Object System.Collections.Generic.List[object]
        foreach ($r in $new) {
            $n = $r.metadata.name
            if ($idx.ContainsKey($n)) {
                if ($ReplaceExisting) { $list[$idx[$n]] = $r; $toRep.Add($r); continue }
                Write-Warning "Rule '$n' already exists on the LB - skipped (use -ReplaceExisting to update it)."; continue
            }
            $list.Add($r); $toAdd.Add($r)
        }
        if ($ReplaceExisting) {
            # final order = rules on the LB that are not in the file (kept first, original order) + the file order
            $fileNames = @($new | ForEach-Object { $_.metadata.name })
            $ordered = New-Object System.Collections.Generic.List[object]
            foreach ($r in $list) { if ($fileNames -notcontains $r.metadata.name) { $ordered.Add($r) } }
            foreach ($r in $new) { $ordered.Add($r) }
            $list = $ordered
        }
        Show-Rules $toAdd.ToArray() '[2] Rules to ADD:'
        if ($toRep.Count) {
            Show-Rules @($toRep | ForEach-Object { $existing[$idx[$_.metadata.name]] }) '[2] Rules to REPLACE - current version on the LB:'
            Show-Rules $toRep.ToArray() '    New version:'
        }
        if ($toAdd.Count -eq 0 -and $toRep.Count -eq 0) { Write-Host 'Nothing to add or replace. No change.'; return }

        $target = $form
        if (-not (Get-Prop $target.spec 'waf_exclusion')) {
            $target.spec | Add-Member -NotePropertyName waf_exclusion -NotePropertyValue ([pscustomobject]@{ waf_exclusion_inline_rules = [pscustomobject]@{ rules = @() } })
        }
        $wx = $target.spec.waf_exclusion
        foreach ($k in @($wx.PSObject.Properties.Name)) { if ($k -ne 'waf_exclusion_inline_rules') { $wx.PSObject.Properties.Remove($k) } }   # e.g. no_waf_exclusion
        if (-not (Get-Prop $wx 'waf_exclusion_inline_rules')) { $wx | Add-Member -NotePropertyName waf_exclusion_inline_rules -NotePropertyValue ([pscustomobject]@{ rules = @() }) }
        $inl = $wx.waf_exclusion_inline_rules
        if (Get-Prop $inl 'rules') { $inl.rules = $list.ToArray() } else { $inl | Add-Member -NotePropertyName rules -NotePropertyValue $list.ToArray() -Force }
        $final = $list.ToArray()
        Write-Host ("    Rules on LB after change: {0} (now {1}); added {2}, replaced {3}. Order: {4}" -f $final.Count, $existing.Count, $toAdd.Count, $toRep.Count, (($final | ForEach-Object { $_.metadata.name }) -join ' > '))
    }

    $json = $target | ConvertTo-Json -Depth 100
    Test-Json $json $final.Count
    $json | Set-Content -Path (Join-Path $OutDir 'proposed-replace.json') -Encoding UTF8
    Write-Host '    Full request body: proposed-replace.json (only waf_exclusion differs from backup)'
    Write-Host ''

    if (-not $Apply) {
        Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to make the change.'
        return
    }

    # ---- 3. confirm + apply ----
    $answer = Read-Host "Type the LB name ($LoadBalancer) to apply the change, anything else to cancel"
    if ($answer -ne $LoadBalancer) { Write-Host 'Cancelled - nothing sent.'; return }

    $now = Invoke-F5 GET $lbPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "LB changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). Re-run. Nothing sent." }

    if (Get-Prop $target 'resource_version') {
        $target.resource_version = $now.resource_version
        $json = $target | ConvertTo-Json -Depth 100
        Test-Json $json $final.Count
    }
    Write-Host '[3] Sending PUT (replace) ...'
    Invoke-F5 PUT $lbPath $json | Out-Null

    # ---- 4. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($lbPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 100 | Set-Content -Path (Join-Path $OutDir 'backup-after.json') -Encoding UTF8
    $afterRules = Get-InlineRules (Get-ReplaceForm $after).spec
    Show-Rules $afterRules '[4] Rules on the LB now:'
    $missing = @($final | Where-Object { $n = $_.metadata.name; -not ($afterRules | Where-Object { $_.metadata.name -eq $n }) })
    if ($missing.Count) { Write-Warning ("Not found after change: " + (($missing | ForEach-Object { $_.metadata.name }) -join ', ')) }
    else { Write-Host 'OK - all expected rules are on the LB.' -ForegroundColor Green }
    Write-Host ''
    Write-Host 'Rollback if needed:'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer {0} -RestoreFrom `"{1}`" -Apply" -f $LoadBalancer, (Join-Path $OutDir 'backup-before.json'))
}
finally {
    Stop-Transcript | Out-Null
}
