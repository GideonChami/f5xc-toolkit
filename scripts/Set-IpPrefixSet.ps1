<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): adds / removes prefixes in ONE existing IP prefix set.

.DESCRIPTION
  Default is DRY-RUN: reads the set, saves a backup, shows which service policies use it, and prints the
  exact prefixes that would be added / removed. Nothing is sent unless -Apply is given AND you type the set name.

  Safety:
    - backup first (backup-before.json); only spec.ipv4_prefixes changes (descriptions of existing entries kept)
    - prefixes to add that are already present are skipped; prefixes to remove that are absent are reported
    - stops if the result would be empty
    - aborts if the set changed between backup and apply (resource_version)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the previous prefix list back

  Plan file format:
    { "ipPrefixSet": "app1-allowed-ips",
      "add":    [ { "prefix": "192.0.2.20/32", "description": "Partner X" } ],
      "remove": [ "192.0.2.99/32" ] }

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-IpPrefixSet.ps1 -PlanFile .\examples\ipset-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-IpPrefixSet.ps1 -PlanFile .\examples\ipset-plan.example.json -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-IpPrefixSet.ps1 -IpPrefixSet app1-allowed-ips -RestoreFrom .\data\<run>\backup-before.json -Apply
#>
[CmdletBinding()]
param(
    [string]$PlanFile,
    [string]$IpPrefixSet,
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
if (-not $PlanFile -and -not $RestoreFrom) { throw 'Give -PlanFile <json> or -IpPrefixSet <name> -RestoreFrom <backup-before.json>.' }
if ($PlanFile -and $RestoreFrom)          { throw 'Use either -PlanFile or -RestoreFrom, not both.' }
$Plan = $null
if ($PlanFile) {
    $Plan = Get-Content $PlanFile -Raw | ConvertFrom-Json
    if ($IpPrefixSet -and $IpPrefixSet -ne $Plan.ipPrefixSet) { throw "Plan is for $($Plan.ipPrefixSet), not $IpPrefixSet" }
    $IpPrefixSet = $Plan.ipPrefixSet
}
if (-not $IpPrefixSet) { throw '-IpPrefixSet is required with -RestoreFrom' }

$Config = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
if (-not $Namespace) { $Namespace = $Config.defaultNamespace }
$BaseUrl = $Config.consoleUrl.TrimEnd('/')
$credFile = [Environment]::ExpandEnvironmentVariables($Config.credentialsPath)
if (-not (Test-Path $credFile)) { throw "Credential file not found: $credFile" }
$sec  = Import-Clixml $credFile
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try     { $Headers = @{ Authorization = 'APIToken ' + [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr); Accept = 'application/json' } }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

$api     = "/api/config/namespaces/$Namespace"
$setPath = "$api/ip_prefix_sets/$IpPrefixSet"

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
    if (-not $rf -or -not (Get-Prop $rf 'spec')) { throw 'The API did not return a replace_form for this IP prefix set - stopping (no change made).' }
    return $rf
}
function ConvertTo-Cidr([string]$p) { $p = $p.Trim(); if ($p -notmatch '/') { $p += '/32' }; return $p }
function Get-Entries($spec) {
    # list of [pscustomobject]@{ ipv4_prefix; description } from ipv4_prefixes (or the legacy 'prefix' list)
    $l = New-Object System.Collections.Generic.List[object]
    $v4 = @(@(Get-Prop $spec 'ipv4_prefixes') | Where-Object { $_ })
    if ($v4.Count) { foreach ($e in $v4) { $l.Add([pscustomobject]@{ ipv4_prefix = (ConvertTo-Cidr $e.ipv4_prefix); description = "$(Get-Prop $e 'description')" }) } }
    else { foreach ($p in @(@(Get-Prop $spec 'prefix') | Where-Object { $_ })) { $l.Add([pscustomobject]@{ ipv4_prefix = (ConvertTo-Cidr $p); description = '' }) } }
    return $l.ToArray()
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'set' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-ipset-{0}-{1}_{2}_{3}" -f $mode, $IpPrefixSet, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "IP set   : $Namespace/$IpPrefixSet"
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    # ---- 1. backup + current state + who uses the set ----
    $cur = Invoke-F5 GET ($setPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 50 | Set-Content -Path (Join-Path $OutDir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    $old = @(Get-Entries $form.spec)
    Write-Host ("    Current prefixes: {0}" -f $old.Count)
    $users = New-Object System.Collections.Generic.List[string]
    try {
        $pl = Invoke-F5 GET "$api/service_policys"
        foreach ($it in @($pl.items)) {
            if (-not $it -or $it.name -like 'ves-io-*') { continue }
            try { $sp = Invoke-F5 GET "$api/service_policys/$($it.name)" } catch { continue }
            if (($sp.spec | ConvertTo-Json -Depth 30 -Compress) -match ('"name":"' + [regex]::Escape($IpPrefixSet) + '"')) { $users.Add($it.name) }
        }
    } catch { Write-Warning "Could not list service policies: $_" }
    Write-Host ("    Used by service policies: {0}" -f $(if ($users.Count) { $users -join ', ' } else { '(none found)' }))
    Write-Host ''

    # ---- 2. target list ----
    if ($RestoreFrom) {
        $bak = Get-ReplaceForm (Get-Content $RestoreFrom -Raw | ConvertFrom-Json)
        if ($bak.metadata.name -ne $IpPrefixSet) { throw "Backup is for '$($bak.metadata.name)'." }
        $new = @(Get-Entries $bak.spec)
    }
    else {
        $have = @($old | ForEach-Object { $_.ipv4_prefix })
        $rem  = @(@($Plan.remove) | Where-Object { $_ } | ForEach-Object { ConvertTo-Cidr "$_" })
        foreach ($r in $rem) { if ($have -notcontains $r) { Write-Warning "remove: $r is not in the set - nothing to remove" } }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($e in $old) { if ($rem -notcontains $e.ipv4_prefix) { $list.Add($e) } }
        foreach ($a in @(@($Plan.add) | Where-Object { $_ })) {
            $c = ConvertTo-Cidr "$($a.prefix)"
            if (@($list | ForEach-Object { $_.ipv4_prefix }) -contains $c) { Write-Host "    add: $c already present - skipped"; continue }
            $list.Add([pscustomobject]@{ ipv4_prefix = $c; description = "$($a.description)" })
        }
        $new = $list.ToArray()
    }
    $oldSet = @($old | ForEach-Object { $_.ipv4_prefix }); $newSet = @($new | ForEach-Object { $_.ipv4_prefix })
    $added   = @($new | Where-Object { $oldSet -notcontains $_.ipv4_prefix })
    $removed = @($old | Where-Object { $newSet -notcontains $_.ipv4_prefix })
    Write-Host ("[2] Change: {0} -> {1} prefixes" -f $old.Count, $new.Count)
    foreach ($a in $added)   { Write-Host ("      + {0,-20} {1}" -f $a.ipv4_prefix, $a.description) -ForegroundColor Green }
    foreach ($r in $removed) { Write-Host ("      - {0,-20} {1}" -f $r.ipv4_prefix, $r.description) -ForegroundColor Yellow }
    if (-not $added.Count -and -not $removed.Count) { Write-Host 'Nothing to change.'; return }
    if (-not $new.Count) { throw 'The result would be an empty set - stopping.' }

    # ---- 3. body ----
    $target = $form
    if ($target.spec.PSObject.Properties['prefix']) { $target.spec.PSObject.Properties.Remove('prefix') }
    if ($target.spec.PSObject.Properties['ipv4_prefixes']) { $target.spec.ipv4_prefixes = $new } else { $target.spec | Add-Member -NotePropertyName ipv4_prefixes -NotePropertyValue $new }
    $json = $target | ConvertTo-Json -Depth 50
    $back = $json | ConvertFrom-Json
    if (@($back.spec.ipv4_prefixes).Count -ne $new.Count -or $back.metadata.name -ne $IpPrefixSet) { throw 'JSON sanity check failed. Nothing sent.' }
    $json | Set-Content -Path (Join-Path $OutDir 'proposed-ipset-replace.json') -Encoding UTF8
    Write-Host '[3] Request body: proposed-ipset-replace.json (only the prefix list differs)'
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply to make the change.'; return }

    # ---- 4. confirm + apply ----
    $answer = Read-Host "Type the IP prefix set name ($IpPrefixSet) to apply the change, anything else to cancel"
    if ($answer -ne $IpPrefixSet) { Write-Host 'Cancelled - nothing sent.'; return }
    $now = Invoke-F5 GET $setPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "Set changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). NOT changed. Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 50 }
    Write-Host '[4] Updating IP prefix set (PUT replace) ...'
    Invoke-F5 PUT $setPath $json | Out-Null

    # ---- 5. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($setPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 50 | Set-Content -Path (Join-Path $OutDir 'backup-after.json') -Encoding UTF8
    $afterSet = @(Get-Entries (Get-ReplaceForm $after).spec | ForEach-Object { $_.ipv4_prefix })
    $miss  = @($newSet | Where-Object { $afterSet -notcontains $_ })
    $extra = @($afterSet | Where-Object { $newSet -notcontains $_ })
    Write-Host ("[5] Set now has {0} prefixes" -f $afterSet.Count)
    if (-not $miss.Count -and -not $extra.Count) { Write-Host 'OK - set matches the plan.' -ForegroundColor Green }
    else { Write-Warning ("Set does not match the plan. Missing: {0}  Unexpected: {1}" -f ($miss -join ' '), ($extra -join ' ')) }
    Write-Host ''
    Write-Host 'Rollback if needed (puts the previous prefix list back):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-IpPrefixSet.ps1 -IpPrefixSet {0} -RestoreFrom `"{1}`" -Apply" -f $IpPrefixSet, (Join-Path $OutDir 'backup-before.json'))
}
finally { Stop-Transcript | Out-Null }
