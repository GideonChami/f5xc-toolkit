<#
.SYNOPSIS
  CHANGE script (not part of the read-only runner): removes ONE origin IP from one or more existing origin pools.

.DESCRIPTION
  Default is DRY-RUN: reads each pool, saves a backup, shows which load balancers use it, and prints the
  exact origins that would be removed. Nothing is sent unless -Apply is given AND you type the pool name.

  Safety:
    - backup first (backup-before.json per pool); only spec.origin_servers changes, every other pool setting is kept
    - only origins whose private_ip / public_ip / vn_private_ip equals the IP are removed; other origins are kept
    - a pool is SKIPPED (not changed) if removing the IP would leave it with no origin
    - aborts if the pool changed between backup and apply (resource_version)
    - verifies after the change; -RestoreFrom <backup-before.json> puts the previous origin list back

  Plan file format:
    { "removeIp": "192.0.2.10",
      "originPools": [ "pool-a", "pool-b", "pool-c" ] }

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-OriginPool.ps1 -PlanFile .\examples\remove-origin-ip-plan.example.json
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-OriginPool.ps1 -PlanFile .\examples\remove-origin-ip-plan.example.json -OriginPool app1-public-ip-origin-pool -Apply
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-OriginPool.ps1 -OriginPool app1-public-ip-origin-pool -RestoreFrom .\data\<run>\<pool>\backup-before.json -Apply
#>
[CmdletBinding()]
param(
    [string]$PlanFile,
    [string]$OriginPool,
    [string]$RemoveIp,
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

# ---- which pools / which IP ----
$pools = @()
if ($RestoreFrom) {
    if ($PlanFile)    { throw 'Use either -PlanFile or -RestoreFrom, not both.' }
    if (-not $OriginPool) { throw '-OriginPool is required with -RestoreFrom.' }
    $pools = @($OriginPool)
}
elseif ($PlanFile) {
    $Plan = Get-Content $PlanFile -Raw | ConvertFrom-Json
    if (-not $RemoveIp) { $RemoveIp = "$($Plan.removeIp)" }
    $pools = @(@($Plan.originPools) | Where-Object { $_ })
    if ($OriginPool) {
        if ($pools -notcontains $OriginPool) { throw "$OriginPool is not in the plan file." }
        $pools = @($OriginPool)
    }
}
else {
    if (-not $OriginPool -or -not $RemoveIp) { throw 'Give -PlanFile, or -OriginPool with -RemoveIp, or -OriginPool with -RestoreFrom.' }
    $pools = @($OriginPool)
}
if (-not $RestoreFrom) {
    if ($RemoveIp -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "-RemoveIp / removeIp must be a plain IPv4 address, got '$RemoveIp'." }
}
if (-not $pools.Count) { throw 'No origin pools to process.' }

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
    if (-not $rf -or -not (Get-Prop $rf 'spec')) { throw 'The API did not return a replace_form for this origin pool - stopping (no change made).' }
    return $rf
}
function Get-OriginIp($o) {
    foreach ($k in 'private_ip', 'public_ip', 'vn_private_ip') {
        $v = Get-Prop $o $k
        if ($null -ne $v) { $ip = Get-Prop $v 'ip'; if ($ip) { return "$ip" } }
    }
    return $null
}
function Get-OriginLabel($o) {
    $ip = Get-OriginIp $o
    if ($ip) { return $ip }
    return '(' + (($o.PSObject.Properties.Name | Where-Object { $_ -ne 'labels' }) -join ',') + ')'
}

$mode  = if ($RestoreFrom) { 'restore' } else { 'remove' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$OutDir = Join-Path $Root ("data\change-originpool-{0}_{1}_{2}" -f $mode, $stamp, $(if ($Apply) { 'apply' } else { 'dryrun' }))
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$usedBy = @{}
foreach ($p in $pools) { $usedBy[$p] = New-Object System.Collections.Generic.List[string] }

function Process-Pool([string]$pool) {
    $poolPath = "$api/origin_pools/$pool"
    $dir = Join-Path $OutDir $pool
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-Host ('=' * 72)
    Write-Host "Pool: $Namespace/$pool"

    # ---- 1. backup + current state ----
    $cur = Invoke-F5 GET ($poolPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $cur | ConvertTo-Json -Depth 50 | Set-Content -Path (Join-Path $dir 'backup-before.json') -Encoding UTF8
    Write-Host "[1] Backup saved: $pool\backup-before.json (resource_version $($cur.resource_version))"
    $form = Get-ReplaceForm $cur
    if ($form.metadata.name -ne $pool) { throw "Unexpected pool name '$($form.metadata.name)'." }
    $old = @(@(Get-Prop $form.spec 'origin_servers') | Where-Object { $_ })
    Write-Host ("    Origins now ({0}): {1}" -f $old.Count, (($old | ForEach-Object { Get-OriginLabel $_ }) -join ', '))
    if ($usedBy[$pool].Count) { Write-Host ("    Used by LBs: {0}" -f ($usedBy[$pool] -join ', ')) }
    elseif (-not $RestoreFrom) { Write-Host '    Used by LBs: (none found)' }

    # ---- 2. target list ----
    if ($RestoreFrom) {
        $bak = Get-ReplaceForm (Get-Content $RestoreFrom -Raw | ConvertFrom-Json)
        if ($bak.metadata.name -ne $pool) { throw "Backup is for '$($bak.metadata.name)', not $pool." }
        $new = @(@(Get-Prop $bak.spec 'origin_servers') | Where-Object { $_ })
        if (-not $new.Count) { throw 'The backup has no origins - stopping.' }
    }
    else {
        $new = @($old | Where-Object { (Get-OriginIp $_) -ne $RemoveIp })
        if ($new.Count -eq $old.Count) { Write-Host "    $RemoveIp is not in this pool - nothing to do."; return }
        if ($new.Count -eq 0) { Write-Warning "Removing $RemoveIp would leave $pool with NO origin - pool skipped, nothing changed."; return }
    }
    $oldL = @($old | ForEach-Object { Get-OriginLabel $_ })
    $newL = @($new | ForEach-Object { Get-OriginLabel $_ })
    $added   = @($newL | Where-Object { $oldL -notcontains $_ })
    $removed = @($oldL | Where-Object { $newL -notcontains $_ })
    if (-not $added.Count -and -not $removed.Count) { Write-Host '    Origin list already matches - nothing to do.'; return }
    Write-Host ("[2] Change: {0} -> {1} origins" -f $old.Count, $new.Count)
    foreach ($a in $added)   { Write-Host ("      + {0}" -f $a) -ForegroundColor Green }
    foreach ($r in $removed) { Write-Host ("      - {0}" -f $r) -ForegroundColor Yellow }

    # ---- 3. body ----
    $target = $form
    $target.spec.origin_servers = @($new)
    $json = $target | ConvertTo-Json -Depth 50
    $back = $json | ConvertFrom-Json
    if (@($back.spec.origin_servers).Count -ne $new.Count -or $back.metadata.name -ne $pool) { throw 'JSON sanity check failed. Nothing sent.' }
    if (-not $RestoreFrom) {
        foreach ($o in @($back.spec.origin_servers)) { if ((Get-OriginIp $o) -eq $RemoveIp) { throw "JSON sanity check failed: $RemoveIp is still in the body. Nothing sent." } }
    }
    $json | Set-Content -Path (Join-Path $dir 'proposed-pool-replace.json') -Encoding UTF8
    Write-Host "[3] Request body: $pool\proposed-pool-replace.json (only spec.origin_servers differs)"
    if (-not $Apply) { Write-Host '    DRY-RUN - nothing was sent to F5.'; return }

    # ---- 4. confirm + apply ----
    $answer = Read-Host "Type the origin pool name ($pool) to apply the change, anything else to skip this pool"
    if ($answer -ne $pool) { Write-Host 'Skipped - nothing sent for this pool.'; return }
    $now = Invoke-F5 GET $poolPath
    if ("$($now.resource_version)" -ne "$($cur.resource_version)") { throw "Pool changed since the backup (resource_version $($cur.resource_version) -> $($now.resource_version)). NOT changed. Re-run." }
    if (Get-Prop $target 'resource_version') { $target.resource_version = $now.resource_version; $json = $target | ConvertTo-Json -Depth 50 }
    Write-Host '[4] Updating origin pool (PUT replace) ...'
    Invoke-F5 PUT $poolPath $json | Out-Null

    # ---- 5. verify ----
    Start-Sleep -Seconds 3
    $after = Invoke-F5 GET ($poolPath + '?response_format=GET_RSP_FORMAT_FOR_REPLACE')
    $after | ConvertTo-Json -Depth 50 | Set-Content -Path (Join-Path $dir 'backup-after.json') -Encoding UTF8
    $afterL = @(@(Get-Prop (Get-ReplaceForm $after).spec 'origin_servers') | Where-Object { $_ } | ForEach-Object { Get-OriginLabel $_ })
    $miss  = @($newL | Where-Object { $afterL -notcontains $_ })
    $extra = @($afterL | Where-Object { $newL -notcontains $_ })
    Write-Host ("[5] Pool now has {0} origin(s): {1}" -f $afterL.Count, ($afterL -join ', '))
    if (-not $miss.Count -and -not $extra.Count) { Write-Host 'OK - pool matches the plan.' -ForegroundColor Green }
    else { Write-Warning ("Pool does not match the plan. Missing: {0}  Unexpected: {1}" -f ($miss -join ' '), ($extra -join ' ')) }
    Write-Host 'Rollback if needed (puts the previous origin list back):'
    Write-Host ("  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-OriginPool.ps1 -OriginPool {0} -RestoreFrom `"{1}`" -Apply" -f $pool, (Join-Path $dir 'backup-before.json'))
}

Start-Transcript -Path (Join-Path $OutDir 'run.log') | Out-Null
try {
    Write-Host "Tenant   : $BaseUrl"
    Write-Host "Pools    : $($pools -join ', ')"
    if (-not $RestoreFrom) { Write-Host "Remove IP: $RemoveIp" }
    Write-Host ("Mode     : {0} - {1}" -f $mode.ToUpper(), $(if ($Apply) { 'APPLY' } else { 'DRY-RUN (nothing will be sent)' }))
    Write-Host "Output   : $OutDir"
    Write-Host ''

    if (-not $RestoreFrom) {
        Write-Host 'Scanning load balancers for these pools ...'
        try {
            $ll = Invoke-F5 GET "$api/http_loadbalancers"
            foreach ($it in @($ll.items)) {
                if (-not $it) { continue }
                try { $lb = Invoke-F5 GET "$api/http_loadbalancers/$($it.name)" } catch { continue }
                $j = ($lb.spec | ConvertTo-Json -Depth 40 -Compress)
                foreach ($p in $pools) { if ($j -match ('"name":"' + [regex]::Escape($p) + '"')) { $usedBy[$p].Add($it.name) } }
            }
        } catch { Write-Warning "Could not scan load balancers: $_" }
        Write-Host ''
    }

    foreach ($p in $pools) { Process-Pool $p }
    Write-Host ''
    if (-not $Apply) { Write-Host 'DRY-RUN finished - nothing was sent to F5. Re-run with -Apply (and -OriginPool <name> to do one pool at a time).' }
}
finally { Stop-Transcript | Out-Null }
