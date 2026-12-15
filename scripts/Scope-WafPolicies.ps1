# ---------------------------------------------------------------------------
# Scope: WafPolicies - dot-sourced by Invoke-F5Audit.ps1
# Checks every WAF (app_firewall) policy used by the HTTP LBs:
#   - real enforcement mode (spec.blocking vs spec.monitoring)
#   - name/mode mismatch (name contains "block" but mode is monitoring, or vice versa)
#   - detection settings that partly act as "monitor only" (signature staging,
#     bot actions set to REPORT, AI risk actions set to report)
#   - which LBs use it, and whether they are internet-advertised
#   - route-level WAF overrides on the LBs
#
# Needs from the caller: $Namespace, $OutDir, function Invoke-F5Get
# Uses helpers from Scope-OriginPools.ps1: Get-Prop, Save-Raw, Get-AdvertiseMode
# PowerShell 5.1 compatible. Read-only (GET only).
#
# Outputs in $OutDir:
#   waf-policies.csv   one row per WAF policy
#   waf-lb-usage.csv   one row per HTTP LB (WAF, mode, advertise, route overrides, flag)
#   raw\waf_<ns>_<name>.json
# ---------------------------------------------------------------------------

$script:WafCache = @{}

function Get-EnumName($obj, [string[]]$choices) {
    # Returns the first property name from $choices that is present on $obj
    foreach ($c in $choices) { if ($null -ne (Get-Prop $obj $c)) { return $c } }
    return ''
}

function Get-WafInfo([string]$ns, [string]$name) {
    $key = "$ns/$name"
    if ($script:WafCache.ContainsKey($key)) { return $script:WafCache[$key] }
    try { $d = Invoke-F5Get "/api/config/namespaces/$ns/app_firewalls/$name" }
    catch {
        Write-Warning "WAF $key could not be read: $_"
        $script:WafCache[$key] = $null
        return $null
    }
    $s = $d.spec

    # ---- Enforcement mode (the key field) ----
    $mode = '(unknown)'
    if     ($null -ne (Get-Prop $s 'blocking'))   { $mode = 'blocking' }
    elseif ($null -ne (Get-Prop $s 'monitoring')) { $mode = 'monitoring' }

    # ---- Detection settings (best-effort) ----
    $detection = Get-EnumName $s @('default_detection_settings', 'detection_settings', 'ai_risk_based_blocking')
    $staging = ''; $accuracy = ''; $threatCamp = ''; $suppression = ''
    $disabledAttack = ''; $disabledViol = ''; $botMal = ''; $botSusp = ''; $botGood = ''; $aiRisk = ''

    $ds = Get-Prop $s 'detection_settings'
    if ($ds) {
        $staging     = Get-EnumName $ds @('disable_staging', 'stage_new_signatures', 'stage_new_and_updated_signatures')
        $threatCamp  = Get-EnumName $ds @('enable_threat_campaigns', 'disable_threat_campaigns')
        $suppression = Get-EnumName $ds @('enable_suppression', 'disable_suppression')

        $sig = Get-Prop $ds 'signature_selection_setting'
        if ($sig) {
            $accuracy = Get-EnumName $sig @('high_medium_low_accuracy_signatures', 'high_medium_accuracy_signatures', 'only_high_accuracy_signatures')
            $ats = Get-Prop $sig 'attack_type_settings'
            if ($ats) { $disabledAttack = (@(Get-Prop $ats 'disabled_attack_types') | Where-Object { $_ } | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.name } }) -join ';' }
            elseif ($null -ne (Get-Prop $sig 'default_attack_type_settings')) { $disabledAttack = '(default)' }
        }

        $vs = Get-Prop $ds 'violation_settings'
        if ($vs) { $disabledViol = (@(Get-Prop $vs 'disabled_violation_types') | Where-Object { $_ }) -join ';' }
        elseif ($null -ne (Get-Prop $ds 'default_violation_settings')) { $disabledViol = '(default)' }

        $bp = Get-Prop $ds 'bot_protection_setting'
        if ($bp) {
            $botMal  = Get-Prop $bp 'malicious_bot_action'
            $botSusp = Get-Prop $bp 'suspicious_bot_action'
            $botGood = Get-Prop $bp 'good_bot_action'
        }
        elseif ($null -ne (Get-Prop $ds 'default_bot_setting')) { $botMal = '(default)' }
    }

    $ai = Get-Prop $s 'ai_risk_based_blocking'
    if ($ai) {
        $aiRisk = 'high=' + (Get-Prop $ai 'high_risk_action') + ';medium=' + (Get-Prop $ai 'medium_risk_action') + ';low=' + (Get-Prop $ai 'low_risk_action')
    }

    $blockPage = Get-EnumName $s @('use_default_blocking_page', 'blocking_page')

    # ---- Name vs. mode ----
    $nameBlock   = ($name -match 'block')
    $nameMonitor = ($name -match 'monitor')
    $mismatch = ''
    if ($nameBlock -and $mode -ne 'blocking')    { $mismatch = 'NAME SAYS BLOCKING, MODE IS ' + $mode.ToUpper() }
    if ($nameMonitor -and $mode -eq 'blocking')  { $mismatch = 'NAME SAYS MONITORING, MODE IS BLOCKING' }

    # "Partial monitoring" hints even when mode = blocking
    $partial = @()
    if ($staging -like 'stage_*')                          { $partial += 'signature staging' }
    if ("$botMal"  -match 'REPORT|IGNORE')                 { $partial += "malicious bots=$botMal" }
    if ("$aiRisk"  -match 'high=\w*REPORT')                { $partial += 'AI high risk=report' }
    if ($disabledAttack -and $disabledAttack -ne '(default)') { $partial += 'attack types disabled' }
    if ($disabledViol   -and $disabledViol   -ne '(default)') { $partial += 'violations disabled' }

    $info = [pscustomobject]@{
        Namespace = $ns; Name = $name; Mode = $mode
        NameSaysBlocking = $nameBlock; Mismatch = $mismatch
        PartialMonitoring = ($partial -join '; ')
        Detection = $detection; SignatureAccuracy = $accuracy; SignatureStaging = $staging
        ThreatCampaigns = $threatCamp; Suppression = $suppression
        DisabledAttackTypes = $disabledAttack; DisabledViolations = $disabledViol
        BotMalicious = $botMal; BotSuspicious = $botSusp; BotGood = $botGood; AIRisk = $aiRisk
        BlockingPage = $blockPage
        UsedBy = New-Object System.Collections.ArrayList
        UsedByInternet = New-Object System.Collections.ArrayList
    }
    $script:WafCache[$key] = $info
    Save-Raw $d ("waf_{0}_{1}.json" -f $ns, $name)
    return $info
}

function Get-RouteWafOverrides($s) {
    # Routes can override the LB WAF (advanced_options). Returns "route#:setting" list.
    $out = @()
    $i = 0
    foreach ($rt in @(Get-Prop $s 'routes')) {
        $i++
        if (-not $rt) { continue }
        foreach ($kind in 'simple_route', 'redirect_route', 'direct_response_route', 'custom_route_object') {
            $r = Get-Prop $rt $kind
            if (-not $r) { continue }
            $ao = Get-Prop $r 'advanced_options'
            if (-not $ao) { continue }
            $af = Get-Prop $ao 'app_firewall'
            if ($af)                                          { $out += "route$($i):waf=$($af.name)" }
            elseif ($null -ne (Get-Prop $ao 'disable_waf'))   { $out += "route$($i):WAF DISABLED" }
        }
    }
    return ($out -join '; ')
}

function Invoke-ScopeWafPolicies {
    $ns = $Namespace

    # ---- 1. All WAF policies in the namespace (also catches unused ones) ----
    Write-Host "[1/3] Reading WAF policies (app_firewalls) in '$ns'..."
    $list = Invoke-F5Get "/api/config/namespaces/$ns/app_firewalls"
    foreach ($w in @($list.items)) { if ($w) { [void](Get-WafInfo $ns $w.name) } }
    Write-Host ("      {0} WAF policies" -f $script:WafCache.Count)

    # ---- 2. HTTP LBs -> WAF ----
    Write-Host "[2/3] Reading HTTP load balancers in '$ns'..."
    $lbList = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers"
    $lbRows = New-Object System.Collections.Generic.List[object]
    foreach ($l in @($lbList.items)) {
        if (-not $l) { continue }
        $d = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers/$($l.name)"
        $s = $d.spec
        $adv = Get-AdvertiseMode $s
        $internet = ($adv -eq 'public-default-vip' -or $adv -eq 'public')

        $wafName = ''; $wafNs = ''; $wafMode = ''
        $af = Get-Prop $s 'app_firewall'
        if ($af) {
            $wafName = $af.name
            $wafNs = Get-Prop $af 'namespace'; if (-not $wafNs) { $wafNs = $ns }
            $wi = Get-WafInfo $wafNs $wafName
            if ($wi) {
                $wafMode = $wi.Mode
                if (-not $wi.UsedBy.Contains($l.name)) { [void]$wi.UsedBy.Add($l.name) }
                if ($internet -and -not $wi.UsedByInternet.Contains($l.name)) { [void]$wi.UsedByInternet.Add($l.name) }
            } else { $wafMode = '(not readable)' }
        }
        elseif ($null -ne (Get-Prop $s 'disable_waf')) { $wafName = '(WAF disabled)'; $wafMode = 'none' }
        else { $wafName = '(unknown)'; $wafMode = '(unknown)' }

        $routeOv = Get-RouteWafOverrides $s

        $flag = @()
        if ($internet -and $wafMode -eq 'monitoring') { $flag += 'INTERNET + WAF MONITORING' }
        if ($internet -and $wafMode -eq 'none')       { $flag += 'INTERNET + NO WAF' }
        if ($internet -and $routeOv -match 'DISABLED') { $flag += 'INTERNET + ROUTE WAF DISABLED' }
        if ($wafName -match 'block' -and $wafMode -eq 'monitoring') { $flag += 'NAME/MODE MISMATCH' }

        $lbRows.Add([pscustomobject]@{
            LB = $l.name; Domains = (@(Get-Prop $s 'domains') -join ';'); Advertise = $adv; Internet = $internet
            WAF = $wafName; WafNamespace = $wafNs; WafMode = $wafMode; RouteWafOverrides = $routeOv
            Flag = ($flag -join '; ')
        })
    }

    # ---- 3. Write + report ----
    Write-Host '[3/3] Writing results...'
    $wafRows = foreach ($w in ($script:WafCache.Values | Where-Object { $_ })) {
        [pscustomobject]@{
            Name = $w.Name; Namespace = $w.Namespace; Mode = $w.Mode; NameSaysBlocking = $w.NameSaysBlocking
            Mismatch = $w.Mismatch; PartialMonitoring = $w.PartialMonitoring
            UsedByCount = $w.UsedBy.Count; InternetLBCount = $w.UsedByInternet.Count
            UsedByLBs = ((@($w.UsedBy) | Sort-Object) -join ';')
            Detection = $w.Detection; SignatureAccuracy = $w.SignatureAccuracy; SignatureStaging = $w.SignatureStaging
            ThreatCampaigns = $w.ThreatCampaigns; Suppression = $w.Suppression
            DisabledAttackTypes = $w.DisabledAttackTypes; DisabledViolations = $w.DisabledViolations
            BotMalicious = $w.BotMalicious; BotSuspicious = $w.BotSuspicious; BotGood = $w.BotGood
            AIRisk = $w.AIRisk; BlockingPage = $w.BlockingPage
        }
    }
    $wafRows = @($wafRows | Sort-Object @{ Expression = { [bool]$_.Mismatch }; Descending = $true }, Mode, Name)
    $wafRows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'waf-policies.csv')
    @($lbRows | Sort-Object @{ Expression = { [bool]$_.Flag }; Descending = $true }, LB) |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'waf-lb-usage.csv')

    $blk  = @($wafRows | Where-Object { $_.Mode -eq 'blocking' }).Count
    $mon  = @($wafRows | Where-Object { $_.Mode -eq 'monitoring' }).Count
    $unk  = @($wafRows | Where-Object { $_.Mode -ne 'blocking' -and $_.Mode -ne 'monitoring' }).Count
    Write-Host ''
    Write-Host ("WAF policies: {0} total - blocking {1}, monitoring {2}, unknown {3}" -f $wafRows.Count, $blk, $mon, $unk)

    $mm = @($wafRows | Where-Object { $_.Mismatch })
    Write-Host ''
    Write-Host ("Name/mode mismatches: {0}" -f $mm.Count)
    if ($mm.Count) { $mm | Format-Table Name, Mode, InternetLBCount, UsedByLBs -AutoSize | Out-String -Width 300 | Write-Host }

    $pm = @($wafRows | Where-Object { $_.PartialMonitoring })
    Write-Host ("Blocking-mode policies with monitor-only parts: {0}" -f @($pm | Where-Object { $_.Mode -eq 'blocking' }).Count)
    if ($pm.Count) { $pm | Format-Table Name, Mode, PartialMonitoring -AutoSize | Out-String -Width 300 | Write-Host }

    $fl = @($lbRows | Where-Object { $_.Flag })
    Write-Host ("Flagged LBs: {0}" -f $fl.Count)
    if ($fl.Count) { $fl | Format-Table LB, Advertise, WAF, WafMode, Flag -AutoSize | Out-String -Width 300 | Write-Host }

    Write-Host ''
    Write-Host "Files written to $OutDir :"
    Write-Host '  waf-policies.csv, waf-lb-usage.csv, raw\waf_*.json'
}
