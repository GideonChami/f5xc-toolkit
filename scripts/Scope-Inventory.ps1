# ---------------------------------------------------------------------------
# Scope: Inventory - dot-sourced by Invoke-F5Audit.ps1
# Full read-only snapshot of the security config of every HTTP LB in the namespace,
# plus every WAF policy, service policy and IP prefix set they can reference.
#
# Needs from the caller: $Namespace, $OutDir, function Invoke-F5Get
# Uses helpers from Scope-OriginPools.ps1: Get-Prop, Save-Raw, Get-AdvertiseMode, Get-CertInfo
# PowerShell 5.1 compatible. Read-only (GET only).
#
# Outputs in $OutDir:
#   inventory-lbs.csv          one row per HTTP LB (advertise, listener/port, HTTP->HTTPS redirect, HSTS, TLS level,
#                              WAF + mode, exclusions, chain, rate limit, bot, MUD, ...)
#   inventory-svcpol.csv       one row per service policy (type, default action, sets, prefixes, countries)
#   raw\lb_<name>.json, raw\waf_<name>.json, raw\svcpol_<name>.json, raw\ipset_<name>.json
# ---------------------------------------------------------------------------

function Get-InvList([string]$kind) {
    # Names of objects owned by this namespace. System objects (ves-io-*, or listed from the
    # shared / system namespace) cannot be read from here and are skipped.
    $l = Invoke-F5Get "/api/config/namespaces/$Namespace/$kind"
    return @(@($l.items) | Where-Object { $_ -and $_.name -notlike 'ves-io-*' -and (-not (Get-Prop $_ 'namespace') -or $_.namespace -eq $Namespace) } |
             ForEach-Object { $_.name } | Sort-Object)
}

function Get-InvObj([string]$kind, [string]$name) {
    # One object; a read error is reported and skipped instead of stopping the whole inventory
    try { return Invoke-F5Get "/api/config/namespaces/$Namespace/$kind/$name" }
    catch { Write-Warning "skipped $kind/$name : $_"; return $null }
}

function Get-InvChoice($s, [string[]]$keys) {
    foreach ($k in $keys) { if ($null -ne (Get-Prop $s $k)) { return $k } }
    return ''
}

function Invoke-ScopeInventory {
    # ---- 1. service policies + prefix sets + WAF policies ----
    Write-Host '[1/3] Reading WAF policies, service policies and IP prefix sets ...'
    $wafMode = @{}
    foreach ($n in (Get-InvList 'app_firewalls')) {
        $w = Get-InvObj 'app_firewalls' $n; if (-not $w) { continue }
        Save-Raw $w ("waf_{0}.json" -f $n)
        $wafMode[$n] = if ($null -ne (Get-Prop $w.spec 'blocking')) { 'blocking' } elseif ($null -ne (Get-Prop $w.spec 'monitoring')) { 'monitoring' } else { '?' }
    }
    $polRows = New-Object System.Collections.Generic.List[object]
    $polDef = @{}
    foreach ($n in (Get-InvList 'service_policys')) {
        $p = Get-InvObj 'service_policys' $n; if (-not $p) { continue }
        Save-Raw $p ("svcpol_{0}.json" -f $n)
        $al = Get-Prop $p.spec 'allow_list'; $dl = Get-Prop $p.spec 'deny_list'
        $lst = if ($al) { $al } elseif ($dl) { $dl } else { $null }
        $type = if ($al) { 'allow_list' } elseif ($dl) { 'deny_list' } elseif (Get-Prop $p.spec 'rule_list') { 'rule_list' } else { 'other' }
        $def = ''
        if ($lst) { $def = (Get-InvChoice $lst @('default_action_next_policy', 'default_action_deny', 'default_action_allow')) -replace '^default_action_', '' }
        $polDef[$n] = $def
        $sets = @(@(Get-Prop $lst 'ip_prefix_set') | Where-Object { $_ } | ForEach-Object { $_.name }) -join ';'
        $pfx  = @(@(Get-Prop (Get-Prop $lst 'prefix_list') 'prefixes') | Where-Object { $_ }) -join ';'
        $ctry = @(@(Get-Prop $lst 'country_list') | Where-Object { $_ }).Count
        $polRows.Add([pscustomobject]@{ Policy = $n; Type = $type; Default = $def; Sets = $sets; Prefixes = $pfx; Countries = $ctry })
    }
    $polRows.ToArray() | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'inventory-svcpol.csv')
    $setCount = 0
    foreach ($n in (Get-InvList 'ip_prefix_sets')) {
        $x = Get-InvObj 'ip_prefix_sets' $n; if (-not $x) { continue }
        Save-Raw $x ("ipset_{0}.json" -f $n); $setCount++
    }
    Write-Host ("      WAF policies: {0}, service policies: {1}, IP prefix sets: {2}" -f $wafMode.Count, $polRows.Count, $setCount)

    # ---- 2. LBs ----
    Write-Host '[2/3] Reading HTTP LBs ...'
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($n in (Get-InvList 'http_loadbalancers')) {
        $lb = Get-InvObj 'http_loadbalancers' $n; if (-not $lb) { continue }
        Save-Raw $lb ("lb_{0}.json" -f $n)
        $s = $lb.spec
        $wref = Get-Prop $s 'app_firewall'
        $waf = if ($null -ne (Get-Prop $s 'disable_waf')) { '(disabled)' } elseif ($wref) { $wref.name } else { '(none)' }
        $wm = if ($wref -and $wafMode.ContainsKey($wref.name)) { $wafMode[$wref.name] } else { '' }
        $inl = Get-Prop (Get-Prop $s 'waf_exclusion') 'waf_exclusion_inline_rules'
        $excl = @(@(Get-Prop $inl 'rules') | Where-Object { $_ }).Count + @(@(Get-Prop $s 'waf_exclusion_rules') | Where-Object { $_ }).Count
        $asp = Get-Prop $s 'active_service_policies'
        $chain = if ($asp) { (@(@(Get-Prop $asp 'policies') | Where-Object { $_ }) | ForEach-Object { $_.name }) -join ' > ' }
                 elseif ($null -ne (Get-Prop $s 'service_policies_from_namespace')) { '(namespace policies)' }
                 else { '(none)' }
        $lastName = if ($asp) { (@(@(Get-Prop $asp 'policies') | Where-Object { $_ }) | Select-Object -Last 1).name } else { '' }
        $lastDef = if ($lastName -and $polDef.ContainsKey($lastName)) { $polDef[$lastName] } else { '' }
        $rl = Get-InvChoice $s @('rate_limit', 'api_rate_limit', 'disable_rate_limit')
        if ($rl -eq 'rate_limit') { $r = Get-Prop (Get-Prop $s 'rate_limit') 'rate_limiter'; if ($r) { $rl = "$($r.total_number)/$($r.unit)" } }
        $bot = Get-InvChoice $s @('bot_defense', 'bot_defense_advanced', 'disable_bot_defense')
        if ($bot -eq 'disable_bot_defense') { $bot = 'disabled' }
        $mud = (Get-InvChoice $s @('enable_malicious_user_detection', 'disable_malicious_user_detection')).Replace('_malicious_user_detection', '')
        $iprep = (Get-InvChoice $s @('enable_ip_reputation', 'disable_ip_reputation')).Replace('_ip_reputation', '')
        # ---- listener: type, port, HTTP->HTTPS redirect, HSTS, TLS security level ----
        $lt = Get-InvChoice $s @('https', 'https_auto_cert', 'http')
        $lo = Get-Prop $s $lt
        $port = "$(Get-Prop $lo 'port')"
        if (-not $port -and (Get-Prop $lo 'port_ranges')) { $port = "range $(Get-Prop $lo 'port_ranges')" }   # port ranges: redirect not supported by F5
        if (-not $port) { $port = if ($lt -eq 'http') { '80' } else { '443 (default)' } }
        $redir = if ($lt -eq 'http') { 'n/a (HTTP only)' } elseif ($null -eq (Get-Prop $lo 'http_redirect')) { 'false' } else { "$(Get-Prop $lo 'http_redirect')".ToLower() }
        $hsts  = if ($lt -eq 'http') { 'n/a' } elseif ($null -eq (Get-Prop $lo 'add_hsts')) { 'false' } else { "$(Get-Prop $lo 'add_hsts')".ToLower() }
        $tcfg = Get-Prop (Get-Prop $lo 'tls_cert_params') 'tls_config'; if (-not $tcfg) { $tcfg = Get-Prop $lo 'tls_config' }
        $tls  = if ($tcfg) { (Get-InvChoice $tcfg @('default_security', 'medium_security', 'low_security', 'custom_security')) -replace '_security$', '' } else { '' }
        $rows.Add([pscustomobject]@{
            LB = $n
            Domains = (@(Get-Prop $s 'domains') -join ';')
            Advertise = (Get-AdvertiseMode $s)
            Cert = (Get-CertInfo $s)
            Listener = $lt; Port = $port; HttpRedirect = $redir; HSTS = $hsts; TlsLevel = $tls
            WAF = $waf; WafMode = $wm; Exclusions = $excl
            Chain = $chain; LastPolicyDefault = $lastDef
            RateLimit = $rl
            Bot = $bot
            MaliciousUser = $mud
            IpReputation = $iprep
            Challenge = (Get-InvChoice $s @('no_challenge', 'js_challenge', 'captcha_challenge', 'policy_based_challenge', 'enable_challenge'))
            BlockedClients = @(@(Get-Prop $s 'blocked_clients') | Where-Object { $_ }).Count
            TrustedClients = @(@(Get-Prop $s 'trusted_clients') | Where-Object { $_ }).Count
            Modified = "$(Get-Prop $lb.system_metadata 'modification_timestamp')"
        })
    }
    $rows.ToArray() | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'inventory-lbs.csv')

    # ---- 3. summary ----
    Write-Host '[3/3] Summary'
    $pub = @($rows | Where-Object { $_.Advertise -match '^public' })
    Write-Host ("      HTTP LBs: {0}, advertised on internet: {1}" -f $rows.Count, $pub.Count)
    Write-Host ("      Internet LBs with WAF in blocking: {0}, monitoring/none: {1}" -f @($pub | Where-Object { $_.WafMode -eq 'blocking' }).Count, @($pub | Where-Object { $_.WafMode -ne 'blocking' }).Count)
    Write-Host ''
    Write-Host 'HTTP -> HTTPS redirect (all LBs):'
    $rows | Group-Object { if ($_.Advertise -match '^public') { 'internet' } elseif ($_.Advertise -eq 'none') { 'not advertised' } else { 'internal (CE VIP)' } }, HttpRedirect |
        Sort-Object Name | Format-Table @{n='Exposure, Redirect';e={$_.Name}}, Count -AutoSize | Out-String -Width 200 | Write-Host
    $noRedir = @($rows | Where-Object { $_.HttpRedirect -ne 'true' } | Sort-Object { -not ($_.Advertise -match '^public') }, LB)
    if ($noRedir.Count) {
        Write-Host 'LBs WITHOUT HTTP->HTTPS redirect (internet first):'
        $noRedir | Format-Table LB, Domains, Advertise, Listener, Port, HttpRedirect, HSTS, TlsLevel -AutoSize | Out-String -Width 300 | Write-Host
    }
    Write-Host ("      HSTS enabled on {0} of {1} LBs" -f @($rows | Where-Object { $_.HSTS -eq 'true' }).Count, $rows.Count)
    Write-Host ''
    Write-Host 'Files: inventory-lbs.csv, inventory-svcpol.csv, raw\lb_*.json, raw\waf_*.json, raw\svcpol_*.json, raw\ipset_*.json'
}
