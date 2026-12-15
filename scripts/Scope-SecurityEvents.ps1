# ---------------------------------------------------------------------------
# Scope: SecurityEvents - dot-sourced by Invoke-F5Audit.ps1
# For one LB (e.g. app1-external-lb):
#   1. pulls access logs (via Invoke-ScopeAccessLogs) -> total requests per host
#   2. pulls security events (WAF / bot / service policy) for the last N hours
#   3. groups WAF hits by host + signature/violation + context + path
#      and adds "legit" hints (distinct IPs, countries, origin response codes, scanner paths)
#   4. reads the WAF exclusion rules of this LB and of a reference LB
#      (-RefLoadBalancer, LB name or domain; default: the LB itself)
#      and marks which hits are already covered / would be covered by the ref rules
#   5. writes proposed exclusions for hits that are not covered
#
# Needs from the caller: $Namespace, $OutDir, $LoadBalancer, $RefLoadBalancer, $HomeCountry, $Hours, $MaxRecords,
#   functions Invoke-F5Get, Invoke-F5Post, Get-Prop, Save-Raw, Invoke-ScopeAccessLogs
# Read-only: GET for config, POST only for the log/event queries. PowerShell 5.1 compatible.
#
# Outputs in $OutDir (in addition to the AccessLogs files):
#   security-events.csv           one row per signature / violation hit
#   summary-by-host.csv           per host: requests, flagged requests, % flagged
#   summary-waf-hits.csv          grouped hits with hints and coverage
#   exclusions-own.csv            current exclusion rules on the LB
#   exclusions-ref.csv            exclusion rules on the reference LB
#   proposed-exclusions.csv       uncovered, not-attack-looking hits -> suggested rule
#   raw\security_events.jsonl
# ---------------------------------------------------------------------------

$script:ScannerPathRx = '(?i)(\.php|\.asp(?!x)|wp-|wordpress|\.env|\.git/|etc/passwd|\.\./|/admin|phpmyadmin|\.sql|\.bak|\.ini|/shell|/cmd|xmlrpc|/vendor/|/boaform|/actuator|/HNAP|/cgi-bin/(?:luci|admin|test)|\.sh$)'

function Read-F5Events([string]$path, [string]$query, [datetime]$start, [datetime]$end, [string]$jsonlFile) {
    $fmt  = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    $body = @{ namespace = $Namespace; query = $query; start_time = $start.ToString($fmt); end_time = $end.ToString($fmt)
               sort = 'DESCENDING'; limit = 500; scroll = $true }
    $list = New-Object System.Collections.Generic.List[object]
    $sw = New-Object System.IO.StreamWriter($jsonlFile, $false, (New-Object System.Text.UTF8Encoding($false)))
    try {
        $resp = Invoke-F5Post $path $body
        $tot = Get-Prop $resp 'total_hits'
        if ($tot) { Write-Host "      total_hits reported by API: $tot" }
        $page = 0
        while ($true) {
            $page++
            $items = @(Get-Prop $resp 'events')
            if (-not $items -or ($items.Count -eq 1 -and $null -eq $items[0])) { $items = @(Get-Prop $resp 'logs') }
            if ($items.Count -eq 0 -or ($items.Count -eq 1 -and $null -eq $items[0])) { break }
            foreach ($i in $items) {
                if ($null -eq $i) { continue }
                $r = if ($i -is [string]) { $i | ConvertFrom-Json } else { $i }
                $list.Add($r)
                $sw.WriteLine(($r | ConvertTo-Json -Depth 10 -Compress))
            }
            Write-Host ("      page {0}: {1} events (total so far {2})" -f $page, $items.Count, $list.Count)
            if ($list.Count -ge $MaxRecords) { Write-Warning "Stopped at -MaxRecords $MaxRecords"; break }
            $sid = Get-Prop $resp 'scroll_id'
            if (-not $sid) { break }
            $resp = Invoke-F5Post "$path/scroll" @{ namespace = $Namespace; scroll_id = $sid }
        }
    }
    finally { $sw.Close() }
    return , $list.ToArray()
}

function New-MergedObject($a, $b) {
    # [pscustomobject] cast of a computed hashtable is unreliable; merge and build explicitly
    $h = @{}
    foreach ($k in $a.Keys) { $h[$k] = $a[$k] }
    foreach ($k in $b.Keys) { $h[$k] = $b[$k] }
    return (New-Object PSObject -Property $h)
}

function ConvertTo-Array($v) {
    if ($null -eq $v) { return @() }
    if ($v -is [string]) {
        $t = $v.Trim()
        if ($t.StartsWith('[') -or $t.StartsWith('{')) { try { return @(($t | ConvertFrom-Json) | ForEach-Object { $_ }) } catch { return @() } }
        return @()
    }
    return @($v)
}

function Split-Context([string]$ctx) {
    # "parameter (ReturnUrl)" -> CONTEXT_PARAMETER / ReturnUrl ; "url" -> CONTEXT_URL
    $c = "$ctx".Trim()
    $name = ''
    if ($c -match '^\s*([A-Za-z_ ]+?)\s*\((.*)\)\s*$') { $c = $Matches[1]; $name = $Matches[2] }
    $k = $c.ToLower() -replace '^context_', ''
    $enum = switch -Regex ($k) {
        '^param'   { 'CONTEXT_PARAMETER' }
        '^header'  { 'CONTEXT_HEADER' }
        '^cookie'  { 'CONTEXT_COOKIE' }
        '^uri'     { 'CONTEXT_URI' }
        '^url'     { 'CONTEXT_URL' }
        '^body'    { 'CONTEXT_BODY' }
        '^request' { 'CONTEXT_REQUEST' }
        '^resp'    { 'CONTEXT_RESPONSE' }
        '^$'       { '' }
        default    { 'CONTEXT_' + $k.ToUpper() }
    }
    return [pscustomobject]@{ Context = $enum; Name = $name }
}

function Get-NormPath([string]$p) {
    if (-not $p) { return '/' }
    $p = ($p -split '\?')[0].ToLower()
    $p = $p -replace '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '{id}'
    $p = $p -replace '/\d+(?=/|$)', '/{n}'
    return $p
}

function Get-CommonPrefix([string[]]$paths) {
    $paths = @($paths | Where-Object { $_ })
    if ($paths.Count -eq 0) { return '/' }
    $pre = $paths[0]
    foreach ($p in $paths) {
        $i = 0
        while ($i -lt $pre.Length -and $i -lt $p.Length -and $pre[$i] -eq $p[$i]) { $i++ }
        $pre = $pre.Substring(0, $i)
    }
    $cut = $pre.LastIndexOf('/')
    if ($cut -le 0) { return '/' }
    return $pre.Substring(0, $cut + 1)
}

function Get-LbByNameOrDomain([string]$nameOrDomain) {
    if ($nameOrDomain -notmatch '\.') {
        return Invoke-F5Get "/api/config/namespaces/$Namespace/http_loadbalancers/$nameOrDomain"
    }
    Write-Host "      Resolving LB for domain $nameOrDomain ..."
    $list = Invoke-F5Get "/api/config/namespaces/$Namespace/http_loadbalancers"
    foreach ($it in @($list.items)) {
        $d = Invoke-F5Get "/api/config/namespaces/$Namespace/http_loadbalancers/$($it.name)"
        if (@(Get-Prop $d.spec 'domains') -contains $nameOrDomain) { Write-Host "      -> $($it.name)"; return $d }
    }
    throw "No HTTP LB in namespace $Namespace has domain $nameOrDomain"
}

function Get-ExclusionRules($lb) {
    # Returns flattened exclusion entries: one row per (rule x excluded item)
    $s = $lb.spec; $lbName = $lb.metadata.name
    $rules = New-Object System.Collections.ArrayList
    foreach ($r in @(Get-Prop $s 'waf_exclusion_rules')) { if ($r) { [void]$rules.Add($r) } }
    $wx = Get-Prop $s 'waf_exclusion'
    if ($wx) {
        $inl = Get-Prop $wx 'waf_exclusion_inline_rules'
        if ($inl) { foreach ($r in @(Get-Prop $inl 'rules')) { if ($r) { [void]$rules.Add($r) } } }
        $pol = Get-Prop $wx 'waf_exclusion_policy'
        if ($pol) {
            $pns = Get-Prop $pol 'namespace'; if (-not $pns) { $pns = $Namespace }
            try {
                $pd = Invoke-F5Get "/api/config/namespaces/$pns/waf_exclusion_policys/$($pol.name)"
                Save-Raw $pd ("wafexclpolicy_{0}_{1}.json" -f $pns, $pol.name)
                foreach ($r in @(Get-Prop $pd.spec 'waf_exclusion_rules')) { if ($r) { [void]$rules.Add($r) } }
            }
            catch { Write-Warning "WAF exclusion policy $pns/$($pol.name) could not be read: $_" }
        }
    }

    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rules) {
        $md = Get-Prop $r 'metadata'
        $rn = if ($md) { $md.name } else { '(unnamed)' }
        $disabled = ($md -and (Get-Prop $md 'disable') -eq $true)
        $dom = if ($null -ne (Get-Prop $r 'any_domain')) { '*' } elseif (Get-Prop $r 'exact_value') { $r.exact_value } elseif (Get-Prop $r 'suffix_value') { '*.' + $r.suffix_value } else { '*' }
        $pk = 'any'; $pv = ''
        if (Get-Prop $r 'path_prefix') { $pk = 'prefix'; $pv = $r.path_prefix }
        elseif (Get-Prop $r 'path_regex') { $pk = 'regex'; $pv = $r.path_regex }
        elseif (Get-Prop $r 'path_exact') { $pk = 'exact'; $pv = $r.path_exact }
        $methods = (@(Get-Prop $r 'methods') | Where-Object { $_ }) -join ';'
        $base = @{ LB = $lbName; Rule = $rn; Disabled = $disabled; Domain = $dom; PathKind = $pk; Path = $pv; Methods = $methods }

        if ($null -ne (Get-Prop $r 'waf_skip_processing')) {
            $out.Add((New-MergedObject $base @{ Type = 'skip_all'; Id = '*'; Context = ''; ContextName = '' })); continue
        }
        $dc = Get-Prop $r 'app_firewall_detection_control'
        if (-not $dc) { continue }
        foreach ($x in @(Get-Prop $dc 'exclude_signature_contexts'))   { if ($x) { $out.Add((New-MergedObject $base @{ Type = 'signature';   Id = "$(Get-Prop $x 'signature_id')"; Context = "$(Get-Prop $x 'context')"; ContextName = "$(Get-Prop $x 'context_name')" })) } }
        foreach ($x in @(Get-Prop $dc 'exclude_violation_contexts'))   { if ($x) { $out.Add((New-MergedObject $base @{ Type = 'violation';   Id = "$(Get-Prop $x 'exclude_violation')"; Context = "$(Get-Prop $x 'context')"; ContextName = "$(Get-Prop $x 'context_name')" })) } }
        foreach ($x in @(Get-Prop $dc 'exclude_attack_type_contexts')) { if ($x) { $out.Add((New-MergedObject $base @{ Type = 'attack_type'; Id = "$(Get-Prop $x 'exclude_attack_type')"; Context = "$(Get-Prop $x 'context')"; ContextName = "$(Get-Prop $x 'context_name')" })) } }
        foreach ($x in @(Get-Prop $dc 'exclude_bot_name_contexts'))    { if ($x) { $out.Add((New-MergedObject $base @{ Type = 'bot_name';    Id = "$(Get-Prop $x 'bot_name')"; Context = ''; ContextName = '' })) } }
    }
    return , $out.ToArray()
}

function Test-ExclCovers($e, $hit, [bool]$ignoreDomain) {
    if ($e.Disabled) { return $false }
    if (-not $ignoreDomain -and $e.Domain -ne '*') {
        if ($e.Domain.StartsWith('*.')) { if (-not $hit.Host.EndsWith($e.Domain.Substring(1))) { return $false } }
        elseif ($e.Domain -ne $hit.Host) { return $false }
    }
    $p = "$($hit.Path)"
    switch ($e.PathKind) {
        'prefix' { if (-not $p.ToLower().StartsWith($e.Path.ToLower())) { return $false } }
        'exact'  { if ($p -ne $e.Path) { return $false } }
        'regex'  { try { if ($p -notmatch $e.Path) { return $false } } catch { return $false } }
    }
    switch ($e.Type) {
        'skip_all'    { return $true }
        'signature'   { if ($hit.Kind -ne 'signature') { return $false }; if ($e.Id -and $e.Id -ne '0' -and $e.Id -ne $hit.Id) { return $false } }
        'violation'   { if ($hit.Kind -ne 'violation') { return $false }; if ($e.Id -ne $hit.Id) { return $false } }
        'attack_type' { if ($e.Id -ne $hit.AttackType) { return $false } }
        'bot_name'    { return ($hit.Kind -eq 'bot' -and $e.Id -eq $hit.Id) }
    }
    if ($e.Context -and $e.Context -ne 'CONTEXT_ANY' -and $e.Context -ne $hit.Context) { return $false }
    if ($e.ContextName -and $hit.ContextName -and $e.ContextName -ne $hit.ContextName) { return $false }
    return $true
}

function Find-Cover($excl, $hit, [bool]$ignoreDomain) {
    $names = @($excl | Where-Object { Test-ExclCovers $_ $hit $ignoreDomain } | ForEach-Object { $_.Rule } | Select-Object -Unique)
    return ($names -join ';')
}

function Invoke-ScopeSecurityEvents {
    if (-not $LoadBalancer) { throw "-LoadBalancer is required for -Scope SecurityEvents (e.g. -LoadBalancer app1-external-lb)" }
    $ref = if ($RefLoadBalancer) { $RefLoadBalancer } else { $LoadBalancer }
    $rawDir = Join-Path $OutDir 'raw'
    if (-not (Test-Path $rawDir)) { New-Item -ItemType Directory -Path $rawDir | Out-Null }

    # ---- 1. LB config, WAF mode, exclusions ----
    Write-Host "[A] Reading LB $LoadBalancer and reference $ref ..."
    $lb = Invoke-F5Get "/api/config/namespaces/$Namespace/http_loadbalancers/$LoadBalancer"
    Save-Raw $lb ("lb_{0}.json" -f $LoadBalancer)
    $domains = @(Get-Prop $lb.spec 'domains')
    $wafRef = Get-Prop $lb.spec 'app_firewall'
    $wafMode = '(no WAF)'
    if ($wafRef) {
        $wns = Get-Prop $wafRef 'namespace'; if (-not $wns) { $wns = $Namespace }
        $w = Invoke-F5Get "/api/config/namespaces/$wns/app_firewalls/$($wafRef.name)"
        $wafMode = if ($null -ne (Get-Prop $w.spec 'blocking')) { 'blocking' } elseif ($null -ne (Get-Prop $w.spec 'monitoring')) { 'monitoring' } else { '(unknown)' }
        $wafMode = "$($wafRef.name) = $wafMode"
    }
    $refLb = Get-LbByNameOrDomain $ref
    Save-Raw $refLb ("lb_{0}.json" -f $refLb.metadata.name)
    $refDomains = @(Get-Prop $refLb.spec 'domains')

    $own = Get-ExclusionRules $lb
    $refX = Get-ExclusionRules $refLb
    @($own)  | Select-Object LB, Rule, Disabled, Domain, PathKind, Path, Methods, Type, Id, Context, ContextName | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'exclusions-own.csv')
    @($refX) | Select-Object LB, Rule, Disabled, Domain, PathKind, Path, Methods, Type, Id, Context, ContextName | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'exclusions-ref.csv')

    # ---- 2. Access logs (totals per host) ----
    Write-Host ''
    Write-Host "[B] Access logs for $LoadBalancer (totals per host) ..."
    Invoke-ScopeAccessLogs
    $acc = @()
    $accFile = Join-Path $OutDir 'access-logs.csv'
    if (Test-Path $accFile) { $acc = @(Import-Csv $accFile) }

    # ---- 3. Security events ----
    Write-Host ''
    Write-Host "[C] Security events for $LoadBalancer, last $Hours h ..."
    $end = (Get-Date).ToUniversalTime(); $start = $end.AddHours(-$Hours)
    $vh = "ves-io-http-loadbalancer-$LoadBalancer"
    $events = Read-F5Events "/api/data/namespaces/$Namespace/app_security/events" "{vh_name=`"$vh`"}" $start $end (Join-Path $rawDir 'security_events.jsonl')
    $keys = @{}; foreach ($e in $events) { foreach ($p in $e.PSObject.Properties.Name) { $keys[$p] = $true } }
    ($keys.Keys | Sort-Object) | Set-Content -Path (Join-Path $rawDir 'security-event-keys.txt') -Encoding UTF8
    Write-Host ("      {0} security events collected" -f $events.Count)

    # ---- 4. Flatten: one row per signature / violation / bot / policy hit ----
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($e in $events) {
        $t = Get-LogTime $e
        $common = @{
            Time       = if ($t) { $t.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            EventType  = "$(Get-Prop $e 'sec_event_type')"
            Action     = "$(Get-Prop $e 'action')"
            Recommended= "$(Get-Prop $e 'recommended_action')"
            Host       = "$(Get-Prop $e 'authority')".ToLower()
            Method     = "$(Get-Prop $e 'method')"
            Path       = "$(Get-Prop $e 'req_path')"
            SrcIP      = "$(Get-Prop $e 'src_ip')"
            Country    = "$(Get-Prop $e 'country')"
            RspCode    = "$(Get-Prop $e 'rsp_code')"
            UserAgent  = "$(Get-Prop $e 'user_agent')"
            ReqId      = "$(Get-Prop $e 'req_id')"
            PolicyHit  = "$(Get-Prop $e 'policy_hits')"
        }
        $added = 0
        foreach ($s in (ConvertTo-Array (Get-Prop $e 'signatures'))) {
            $cx = Split-Context (Get-Prop $s 'context')
            $hits.Add((New-MergedObject $common @{ Kind = 'signature'; Id = "$(Get-Prop $s 'id')"; Name = "$(Get-Prop $s 'name')"
                AttackType = "$(Get-Prop $s 'attack_type')"; Context = $cx.Context; ContextName = $cx.Name; Matching = "$(Get-Prop $s 'matching_info')" })); $added++
        }
        foreach ($v in (ConvertTo-Array (Get-Prop $e 'violations'))) {
            $cx = Split-Context (Get-Prop $v 'context')
            $hits.Add((New-MergedObject $common @{ Kind = 'violation'; Id = "$(Get-Prop $v 'name')"; Name = "$(Get-Prop $v 'name')"
                AttackType = "$(Get-Prop $v 'attack_type')"; Context = $cx.Context; ContextName = $cx.Name; Matching = '' })); $added++
        }
        $bot = Get-Prop $e 'bot_info'
        if ($bot -is [string]) { $bot = (ConvertTo-Array $bot) | Select-Object -First 1 }
        if ($bot -and (Get-Prop $bot 'name') -and "$(Get-Prop $bot 'classification')" -match 'malicious|suspicious') {
            $hits.Add((New-MergedObject $common @{ Kind = 'bot'; Id = "$(Get-Prop $bot 'name')"; Name = "$(Get-Prop $bot 'name') ($(Get-Prop $bot 'classification'))"
                AttackType = ''; Context = ''; ContextName = ''; Matching = '' })); $added++
        }
        if ($added -eq 0) {
            $hits.Add((New-MergedObject $common @{ Kind = 'event'; Id = "$(Get-Prop $e 'sec_event_name')"; Name = "$(Get-Prop $e 'sec_event_name')"
                AttackType = ''; Context = ''; ContextName = ''; Matching = '' }))
        }
    }
    $hits = $hits.ToArray()
    $hits | Select-Object Time, Host, EventType, Kind, Id, Name, AttackType, Context, ContextName, Matching, Action, Recommended, Method, Path, SrcIP, Country, RspCode, UserAgent, ReqId |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'security-events.csv')

    # ---- 5. Per host: requests vs. flagged ----
    $allHosts = @(@($acc | ForEach-Object { "$($_.Host)".ToLower() }) + @($hits | ForEach-Object { $_.Host })) | Where-Object { $_ } | Select-Object -Unique
    $byHost = foreach ($h in $allHosts) {
        $req = @($acc | Where-Object { "$($_.Host)".ToLower() -eq $h })
        $hh  = @($hits | Where-Object { $_.Host -eq $h })
        $waf = @($hh | Where-Object { $_.EventType -match 'waf' })
        $flaggedReq = @($waf | ForEach-Object { $_.ReqId } | Where-Object { $_ } | Select-Object -Unique).Count
        [pscustomobject]@{
            Host = $h; Requests = $req.Count
            OK_2xx_3xx = @($req | Where-Object { $_.RspCode -match '^[23]' }).Count
            DistinctClientIPs = @($req | ForEach-Object { $_.SrcIP } | Select-Object -Unique).Count
            WafFlaggedRequests = $flaggedReq
            PctFlagged = if ($req.Count) { [math]::Round(100 * $flaggedReq / $req.Count, 2) } else { '' }
            WafBlockedNow = @($waf | Where-Object { $_.Action -match 'block' } | ForEach-Object { $_.ReqId } | Select-Object -Unique).Count
            SvcPolicyEvents = @($hh | Where-Object { $_.EventType -match 'svc_policy' }).Count
            BotEvents = @($hh | Where-Object { $_.EventType -match 'bot' -or $_.Kind -eq 'bot' }).Count
        }
    }
    $byHost = @($byHost | Sort-Object Requests -Descending)
    $byHost | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'summary-by-host.csv')

    # ---- 6. Group WAF hits, hints, coverage ----
    $wafHits = @($hits | Where-Object { $_.Kind -in 'signature', 'violation', 'bot' })
    $hc = "$HomeCountry".Trim().ToUpper()
    $hcRx = '^' + [regex]::Escape($hc) + '$'
    $groups = $wafHits | Group-Object Host, Kind, Id, Context, ContextName, { Get-NormPath $_.Path }
    $sum = foreach ($g in $groups) {
        $f = $g.Group[0]
        $ips = @($g.Group | ForEach-Object { $_.SrcIP } | Select-Object -Unique)
        $ctry = @($g.Group | ForEach-Object { $_.Country } | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending | ForEach-Object { "$($_.Name):$($_.Count)" })
        $ok = @($g.Group | Where-Object { $_.RspCode -match '^[23]' }).Count
        $okPct = [math]::Round(100 * $ok / $g.Count, 0)
        $ilPct = if ($hc) { [math]::Round(100 * @($g.Group | Where-Object { $_.Country -match $hcRx }).Count / $g.Count, 0) } else { 0 }
        $scanner = ($f.Path -match $script:ScannerPathRx)
        $hint = 'REVIEW'
        if ($scanner -or ($ips.Count -le 2 -and $okPct -lt 30)) { $hint = 'LIKELY_ATTACK' }
        elseif ($ips.Count -ge 3 -and $okPct -ge 70)            { $hint = 'LIKELY_LEGIT' }
        $ownCov = Find-Cover $own  $f $false
        $refCov = Find-Cover $refX $f $true
        [pscustomobject]@{
            Host = $f.Host; Kind = $f.Kind; Id = $f.Id; Name = $f.Name; AttackType = $f.AttackType
            Context = $f.Context; ContextName = $f.ContextName; NormPath = Get-NormPath $f.Path
            Hits = $g.Count; DistinctIPs = $ips.Count; PctHomeCountry = $ilPct; PctOriginOK = $okPct
            Countries = ($ctry | Select-Object -First 5) -join ' '
            ExampleIPs = ($ips | Select-Object -First 5) -join ' '
            ExamplePaths = (@($g.Group | ForEach-Object { $_.Path } | Select-Object -Unique) | Select-Object -First 3) -join ' | '
            ExampleMatch = (@($g.Group | ForEach-Object { $_.Matching } | Where-Object { $_ } | Select-Object -Unique) | Select-Object -First 2) -join ' | '
            Hint = $hint; CoveredOwn = $ownCov; CoveredByRefRule = $refCov
            LastSeen = ($g.Group | Sort-Object Time | Select-Object -Last 1).Time
        }
    }
    $sum = @($sum | Sort-Object @{e={ switch ($_.Hint) { 'LIKELY_LEGIT' {0} 'REVIEW' {1} default {2} } }}, @{e='Hits'; Descending=$true})
    $sum | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'summary-waf-hits.csv')

    # ---- 7. Proposed exclusions (not covered by own rules, not attack-looking) ----
    $prop = $sum | Where-Object { -not $_.CoveredOwn -and $_.Hint -ne 'LIKELY_ATTACK' } |
        Group-Object Host, Kind, Id, Context, ContextName | ForEach-Object {
            $f = $_.Group[0]
            [pscustomobject]@{
                Domain = $f.Host
                PathPrefix = Get-CommonPrefix @($_.Group | ForEach-Object { $_.NormPath -replace '\{.*$', '' })
                Kind = $f.Kind; Id = $f.Id; Name = $f.Name; Context = $f.Context; ContextName = $f.ContextName
                Hits = ($_.Group | Measure-Object Hits -Sum).Sum
                DistinctIPs = ($_.Group | Measure-Object DistinctIPs -Maximum).Maximum
                Hint = (@($_.Group | ForEach-Object { $_.Hint } | Select-Object -Unique) -join '/')
                SameAsRefRule = (@($_.Group | ForEach-Object { $_.CoveredByRefRule } | Where-Object { $_ } | Select-Object -Unique) -join ';')
            }
        } | Sort-Object Hits -Descending
    @($prop) | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'proposed-exclusions.csv')

    # ---- Console ----
    Write-Host ''
    Write-Host '=================================================================='
    Write-Host ("LB        : {0}   domains: {1}" -f $LoadBalancer, ($domains -join ', '))
    Write-Host ("WAF       : {0}" -f $wafMode)
    Write-Host ("Reference : {0}   domains: {1}" -f $refLb.metadata.name, ($refDomains -join ', '))
    Write-Host ("Exclusion entries: own {0}, reference {1}" -f @($own).Count, @($refX).Count)
    Write-Host ("Window    : last {0} h, {1} requests, {2} security events" -f $Hours, $acc.Count, $events.Count)
    Write-Host '=================================================================='
    Write-Host ''
    Write-Host 'Per host:'
    $byHost | Format-Table Host, Requests, OK_2xx_3xx, DistinctClientIPs, WafFlaggedRequests, PctFlagged, WafBlockedNow, SvcPolicyEvents, BotEvents -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host 'Security event types:'
    $hits | Group-Object EventType, Action | Sort-Object Count -Descending | Format-Table Count, Name -AutoSize | Out-String -Width 200 | Write-Host
    Write-Host 'Reference LB exclusion rules:'
    @($refX) | Format-Table Rule, Domain, PathKind, Path, Type, Id, Context, ContextName -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host 'WAF hits (top 30, LIKELY_LEGIT / REVIEW first):'
    $sum | Select-Object -First 30 | Format-Table Hint, Host, Kind, Id, Name, Context, ContextName, NormPath, Hits, DistinctIPs, PctHomeCountry, PctOriginOK, CoveredOwn, CoveredByRefRule -AutoSize | Out-String -Width 400 | Write-Host
    Write-Host 'Proposed exclusions (not covered on this LB, not attack-looking):'
    @($prop) | Select-Object -First 30 | Format-Table Domain, PathPrefix, Kind, Id, Name, Context, ContextName, Hits, DistinctIPs, Hint, SameAsRefRule -AutoSize | Out-String -Width 400 | Write-Host
    Write-Host "Files written to $OutDir :"
    Write-Host '  summary-by-host.csv, summary-waf-hits.csv, proposed-exclusions.csv, security-events.csv,'
    Write-Host '  exclusions-own.csv, exclusions-ref.csv, access-logs.csv, raw\security_events.jsonl, raw\security-event-keys.txt'
}
