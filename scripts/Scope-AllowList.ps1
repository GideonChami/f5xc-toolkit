# ---------------------------------------------------------------------------
# Scope: AllowList - dot-sourced by Invoke-F5Audit.ps1   (READ-ONLY, GET only)
# Compares the source IPs allowed on an HTTP LB with a desired list (CSV).
#
# Reads: the LB -> active service policies -> each policy (allow_list / deny_list /
#        rule_list) -> referenced ip_prefix_sets; plus the LB's trusted_clients.
# Input CSV columns: Prefix, Description, Action (KEEP/REMOVE/CONFIRM/IGNORE), Note
#
# Needs from the caller: $Namespace, $OutDir, $LoadBalancer, $AllowListCsv,
#   functions Invoke-F5Get, Get-Prop, Save-Raw
# PowerShell 5.1 compatible.
#
# Outputs in $OutDir:
#   f5-current-prefixes.csv   every IP/prefix found on the LB, with policy / rule / action
#   allowlist-compare.csv     desired list vs F5: REMOVE_FROM_F5 / MISSING_IN_F5 / ONLY_IN_F5 / OK / ...
#   f5-policies-summary.csv   per policy: type, default action, countries, prefix count
#   raw\svcpol_*.json, raw\ipset_*.json
# ---------------------------------------------------------------------------

$script:Ipv4Re = '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$'

function Get-CidrRange([string]$cidr) {
    $parts = $cidr.Trim().Split('/')
    $b = ([System.Net.IPAddress]::Parse($parts[0])).GetAddressBytes()
    $ip = ([int64]$b[0] * 16777216) + ([int64]$b[1] * 65536) + ([int64]$b[2] * 256) + [int64]$b[3]
    $len = 32; if ($parts.Count -gt 1) { $len = [int]$parts[1] }
    $size = [int64][math]::Pow(2, 32 - $len)
    $start = [int64]([math]::Floor($ip / $size) * $size)
    return [pscustomobject]@{ Start = $start; End = $start + $size - 1; Len = $len }
}

function Test-CidrContains([string]$outer, [string]$inner) {
    $o = Get-CidrRange $outer; $i = Get-CidrRange $inner
    return ($i.Start -ge $o.Start -and $i.End -le $o.End)
}

function ConvertTo-Cidr([string]$p) {
    $p = $p.Trim()
    if ($p -notmatch '/') { return "$p/32" }
    return $p
}

$script:IpSetCache = @{}
function Get-IpPrefixSet([string]$ns, [string]$name) {
    $key = "$ns/$name"
    if ($script:IpSetCache.ContainsKey($key)) { return $script:IpSetCache[$key] }
    $list = @()
    try {
        $d = Invoke-F5Get "/api/config/namespaces/$ns/ip_prefix_sets/$name"
        Save-Raw $d ("ipset_{0}_{1}.json" -f $ns, $name)
        $s = $d.spec
        foreach ($p in @(Get-Prop $s 'prefix')) { if ($p) { $list += [pscustomobject]@{ Prefix = "$p"; Desc = '' } } }
        foreach ($p in @(Get-Prop $s 'ipv4_prefixes')) {
            if ($p) { $list += [pscustomobject]@{ Prefix = "$(Get-Prop $p 'ipv4_prefix')"; Desc = "$(Get-Prop $p 'description')" } }
        }
    }
    catch { Write-Warning "ip_prefix_set $key could not be read: $_" }
    $script:IpSetCache[$key] = $list
    return $list
}

# Walk any JSON node; emit every IPv4 string and every referenced ip_prefix_set member
function Find-Prefixes($node, [string]$ns, [string]$path, [bool]$invert) {
    if ($null -eq $node) { return }
    if ($node -is [string]) {
        if ($node -match $script:Ipv4Re) { [pscustomobject]@{ Prefix = $node; Path = $path; Invert = $invert; Via = 'inline'; Desc = '' } }
        return
    }
    if ($node -is [System.Management.Automation.PSCustomObject]) {
        $inv = $invert
        if ((Get-Prop $node 'invert_match') -eq $true -or (Get-Prop $node 'invert_matcher') -eq $true) { $inv = -not $invert }
        foreach ($p in $node.PSObject.Properties) {
            if ($p.Name -in @('ip_prefix_set', 'prefix_sets', 'ip_prefix_sets')) {
                foreach ($ref in @($p.Value)) {
                    if (-not $ref) { continue }
                    $rn = Get-Prop $ref 'name'; if (-not $rn) { continue }
                    $rns = Get-Prop $ref 'namespace'; if (-not $rns) { $rns = $ns }
                    foreach ($m in (Get-IpPrefixSet $rns $rn)) {
                        [pscustomobject]@{ Prefix = $m.Prefix; Path = "$path.$($p.Name)"; Invert = $inv; Via = "ip_prefix_set:$rn"; Desc = $m.Desc }
                    }
                }
            }
            else { Find-Prefixes $p.Value $ns "$path.$($p.Name)" $inv }
        }
        return
    }
    if ($node -is [System.Collections.IEnumerable]) { foreach ($i in $node) { Find-Prefixes $i $ns $path $invert } }
}

function Get-Countries($node) {
    $json = $node | ConvertTo-Json -Depth 30 -Compress
    return (@([regex]::Matches($json, 'COUNTRY_[A-Z]{2}') | ForEach-Object { $_.Value } | Select-Object -Unique) -join ';')
}

function Invoke-ScopeAllowList {
    if (-not $LoadBalancer) { throw '-LoadBalancer is required for -Scope AllowList' }
    if (-not $AllowListCsv -or -not (Test-Path $AllowListCsv)) { throw "-AllowListCsv not found: $AllowListCsv" }
    $ns = $Namespace

    # ---- 1. LB + its service policies ----
    Write-Host "[1/3] Reading LB $LoadBalancer and its service policies..."
    $lb = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers/$LoadBalancer"
    Save-Raw $lb ("lb_{0}.json" -f $LoadBalancer)
    $s = $lb.spec

    $found = New-Object System.Collections.Generic.List[object]
    $polSummary = New-Object System.Collections.Generic.List[object]
    $order = 0

    $asp = Get-Prop $s 'active_service_policies'
    $refs = @(); if ($asp) { $refs = @(Get-Prop $asp 'policies') | Where-Object { $_ } }
    if (-not $asp) { Write-Warning 'LB has no active_service_policies (namespace default or none).' }

    foreach ($ref in $refs) {
        $order++
        $pns = Get-Prop $ref 'namespace'; if (-not $pns) { $pns = $ns }
        $pname = $ref.name
        try { $pol = Invoke-F5Get "/api/config/namespaces/$pns/service_policys/$pname" }
        catch { Write-Warning "service policy $pns/$pname could not be read: $_"; continue }
        Save-Raw $pol ("svcpol_{0}_{1}.json" -f $pns, $pname)
        $ps = $pol.spec

        $type = 'other'; $default = ''
        $al = Get-Prop $ps 'allow_list'; $dl = Get-Prop $ps 'deny_list'; $rl = Get-Prop $ps 'rule_list'
        if ($al) {
            $type = 'allow_list'
            foreach ($k in 'default_action_deny', 'default_action_next_policy', 'default_action_allow') { if ($null -ne (Get-Prop $al $k)) { $default = $k -replace 'default_action_', '' } }
            foreach ($f in (Find-Prefixes $al $pns 'allow_list' $false)) { $f | Add-Member Policy $pname; $f | Add-Member Order $order; $f | Add-Member Rule ''; $f | Add-Member Action 'ALLOW'; $found.Add($f) }
        }
        if ($dl) {
            $type = 'deny_list'
            foreach ($k in 'default_action_deny', 'default_action_next_policy', 'default_action_allow') { if ($null -ne (Get-Prop $dl $k)) { $default = $k -replace 'default_action_', '' } }
            foreach ($f in (Find-Prefixes $dl $pns 'deny_list' $false)) { $f | Add-Member Policy $pname; $f | Add-Member Order $order; $f | Add-Member Rule ''; $f | Add-Member Action 'DENY'; $found.Add($f) }
        }
        if ($rl) {
            $type = 'rule_list'
            foreach ($r in @(Get-Prop $rl 'rules')) {
                if (-not $r) { continue }
                $rname = Get-Prop (Get-Prop $r 'metadata') 'name'
                $rspec = Get-Prop $r 'spec'
                $act = "$(Get-Prop $rspec 'action')"
                foreach ($f in (Find-Prefixes $rspec $pns "rule:$rname" $false)) { $f | Add-Member Policy $pname; $f | Add-Member Order $order; $f | Add-Member Rule $rname; $f | Add-Member Action $act; $found.Add($f) }
            }
        }
        if ($null -ne (Get-Prop $ps 'allow_all_requests')) { $type = 'allow_all_requests' }
        if ($null -ne (Get-Prop $ps 'deny_all_requests'))  { $type = 'deny_all_requests' }

        $polSummary.Add([pscustomobject]@{
            Order = $order; Policy = $pname; Namespace = $pns; Type = $type; DefaultAction = $default
            Countries = (Get-Countries $ps)
            Prefixes = @($found | Where-Object { $_.Policy -eq $pname }).Count
        })
    }

    # LB-level trusted / blocked clients
    foreach ($k in 'trusted_clients', 'blocked_clients') {
        $tc = Get-Prop $s $k
        if ($tc) {
            foreach ($f in (Find-Prefixes $tc $ns $k $false)) {
                $f | Add-Member Policy "(LB $k)"; $f | Add-Member Order 0; $f | Add-Member Rule ''
                $f | Add-Member Action $(if ($k -eq 'trusted_clients') { 'TRUSTED' } else { 'BLOCKED' }); $found.Add($f)
            }
        }
    }

    $cur = @($found | ForEach-Object {
        [pscustomobject]@{
            Order = $_.Order; Policy = $_.Policy; Rule = $_.Rule; Action = $_.Action; Invert = $_.Invert
            Prefix = (ConvertTo-Cidr $_.Prefix); Via = $_.Via; F5Description = $_.Desc; Path = $_.Path
        }
    })
    $cur | Sort-Object Order, Policy, Prefix | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'f5-current-prefixes.csv')
    $polSummary | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'f5-policies-summary.csv')
    Write-Host ("      {0} policies, {1} prefix entries found" -f $polSummary.Count, $cur.Count)

    # ---- 2. Compare ----
    Write-Host '[2/3] Comparing with desired list...'
    $want = @(Import-Csv $AllowListCsv | Where-Object { $_.Prefix })
    $allowLike = @($cur | Where-Object { -not $_.Invert -and $_.Action -match 'ALLOW|TRUSTED' })
    $rows = New-Object System.Collections.Generic.List[object]

    foreach ($w in $want) {
        $p = ConvertTo-Cidr $w.Prefix
        # Action column (KEEP/REMOVE/CONFIRM/IGNORE); fall back to legacy Include Y/N
        $act = "$($w.Action)".ToUpper()
        if (-not $act) { $act = if ($w.Include -eq 'Y') { 'KEEP' } else { 'IGNORE' } }
        $hits = @($cur | Where-Object { Test-CidrContains $_.Prefix $p })
        $allowHits = @($allowLike | Where-Object { Test-CidrContains $_.Prefix $p })
        $where = (@($hits | ForEach-Object { "$($_.Policy)$(if ($_.Rule) { '/' + $_.Rule })[$($_.Action)$(if ($_.Invert) { ',NOT' })] $($_.Prefix)" }) | Select-Object -Unique) -join ' | '
        $wider = @($hits | Where-Object { $_.Prefix -ne $p }).Count -gt 0
        switch ($act) {
            'KEEP'    { $status = if ($allowHits.Count) { 'OK' } elseif ($hits.Count) { 'PRESENT_NOT_ALLOW' } else { 'MISSING_IN_F5' } }
            'REMOVE'  { $status = if ($hits.Count) { if ($wider) { 'REMOVE_COVERED_BY_WIDER' } else { 'REMOVE_FROM_F5' } } else { 'ALREADY_ABSENT' } }
            'CONFIRM' { $status = if ($hits.Count) { 'CONFIRM_IN_F5' } else { 'CONFIRM_NOT_IN_F5' } }
            default   { $status = if ($hits.Count) { 'IGNORED_BUT_IN_F5' } else { 'IGNORED' } }
        }
        $rows.Add([pscustomobject]@{ Status = $status; Action = $act; Prefix = $p; Description = $w.Description; Note = $w.Note; FoundInF5 = $where })
    }

    $wantCidrs = @($want | ForEach-Object { ConvertTo-Cidr $_.Prefix })
    foreach ($c in ($cur | Sort-Object Prefix -Unique)) {
        $covers = @($wantCidrs | Where-Object { Test-CidrContains $c.Prefix $_ -or (Test-CidrContains $_ $c.Prefix) })
        if ($covers.Count -eq 0) {
            $where = (@($cur | Where-Object { $_.Prefix -eq $c.Prefix } | ForEach-Object { "$($_.Policy)$(if ($_.Rule) { '/' + $_.Rule })[$($_.Action)]" }) | Select-Object -Unique) -join ' | '
            $rows.Add([pscustomobject]@{ Status = 'ONLY_IN_F5'; Action = ''; Prefix = $c.Prefix; Description = $c.F5Description; Note = 'not in desired list'; FoundInF5 = $where })
        }
    }

    $order2 = @{ 'REMOVE_FROM_F5' = 1; 'REMOVE_COVERED_BY_WIDER' = 2; 'MISSING_IN_F5' = 3; 'PRESENT_NOT_ALLOW' = 4; 'CONFIRM_IN_F5' = 5; 'CONFIRM_NOT_IN_F5' = 6; 'ONLY_IN_F5' = 7; 'IGNORED_BUT_IN_F5' = 8; 'OK' = 9; 'ALREADY_ABSENT' = 10; 'IGNORED' = 11 }
    $rows = @($rows | Sort-Object @{ Expression = { $order2[$_.Status] } }, Prefix)
    $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'allowlist-compare.csv')

    # ---- 3. Console ----
    Write-Host '[3/3] Results'
    Write-Host ''
    Write-Host 'Service policies on the LB (in evaluation order):'
    $polSummary | Format-Table Order, Policy, Type, DefaultAction, Prefixes, Countries -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host 'Comparison:'
    $rows | Group-Object Status | Select-Object Name, Count | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    $rows | Where-Object { $_.Status -ne 'IGNORED' } | Format-Table Status, Prefix, Description, FoundInF5 -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host "Files written to $OutDir :"
    Write-Host '  allowlist-compare.csv, f5-current-prefixes.csv, f5-policies-summary.csv, raw\*.json'
}
