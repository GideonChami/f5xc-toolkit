# ---------------------------------------------------------------------------
# Scope: OriginPools - dot-sourced by Invoke-F5Audit.ps1
# Maps HTTP LBs -> origin pools -> origin addresses and finds origins shared
# by more than one LB (consolidation candidates).
#
# Needs from the caller (script scope): $Namespace, $OutDir, $Config,
#   function Invoke-F5Get  (GET-only wrapper)
# PowerShell 5.1 compatible. Read-only.
#
# Outputs in $OutDir:
#   lb-origin-mapping.csv        one row per LB / pool / origin
#   origin-pools.csv             pool inventory incl. which LBs use it (unused pools too)
#   shared-origin-candidates.csv one row per origin used by >1 LB
#   raw\lb_<name>.json, raw\pool_<ns>_<name>.json  (secrets redacted)
# ---------------------------------------------------------------------------

function Get-Prop($obj, [string]$name) {
    if ($null -ne $obj -and $obj.PSObject.Properties[$name]) { return $obj.$name }
    return $null
}

function Remove-Secrets($o) {
    if ($o -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in @($o.PSObject.Properties)) {
            if ($p.Name -match 'private_key|password|secret|blindfold') { $p.Value = '(redacted)' }
            else { Remove-Secrets $p.Value }
        }
    }
    elseif ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) {
        foreach ($i in $o) { Remove-Secrets $i }
    }
}

function Save-Raw($obj, [string]$fileName) {
    $dir = Join-Path $OutDir 'raw'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $copy = $obj | ConvertTo-Json -Depth 50 | ConvertFrom-Json   # deep copy
    Remove-Secrets $copy
    $copy | ConvertTo-Json -Depth 50 | Set-Content -Path (Join-Path $dir $fileName) -Encoding UTF8
}

function Get-OriginAddress($o) {
    $kinds = 'private_ip', 'public_ip', 'private_name', 'public_name', 'vn_private_ip', 'vn_private_name',
             'k8s_service', 'consul_service', 'custom_endpoint_object'
    foreach ($k in $kinds) {
        $v = Get-Prop $o $k
        if ($null -eq $v) { continue }
        $addr = Get-Prop $v 'ip'
        if (-not $addr) { $addr = Get-Prop $v 'dns_name' }
        if (-not $addr) { $addr = Get-Prop $v 'service_name' }
        if (-not $addr) { $ep = Get-Prop $v 'endpoint'; if ($ep) { $addr = 'endpoint:' + $ep.name } }
        if (-not $addr) { $addr = "($k)" }
        $site = ''
        $sl = Get-Prop $v 'site_locator'
        if ($sl) {
            $st = Get-Prop $sl 'site'; $vs = Get-Prop $sl 'virtual_site'
            if ($st) { $site = $st.name } elseif ($vs) { $site = 'vsite:' + $vs.name }
        }
        return [pscustomobject]@{ Addr = $addr; Kind = $k; Site = $site }
    }
    return [pscustomobject]@{ Addr = '(other: ' + ($o.PSObject.Properties.Name -join ',') + ')'; Kind = 'other'; Site = '' }
}

$script:PoolCache = @{}

function Get-PoolInfo([string]$ns, [string]$name) {
    $key = "$ns/$name"
    if ($script:PoolCache.ContainsKey($key)) { return $script:PoolCache[$key] }
    try { $d = Invoke-F5Get "/api/config/namespaces/$ns/origin_pools/$name" }
    catch { Write-Warning "Pool $key could not be read: $_"; $script:PoolCache[$key] = $null; return $null }
    $s = $d.spec

    $port = Get-Prop $s 'port'
    if (-not $port) { if (Get-Prop $s 'automatic_port') { $port = 'auto' } elseif (Get-Prop $s 'lb_port') { $port = 'lb-port' } }

    $tls = 'no_tls'; $sni = ''; $verify = ''
    $useTls = Get-Prop $s 'use_tls'
    if ($useTls) {
        $tls = 'tls'
        if     (Get-Prop $useTls 'sni')                    { $sni = $useTls.sni }
        elseif (Get-Prop $useTls 'use_host_header_as_sni') { $sni = '(host header)' }
        elseif (Get-Prop $useTls 'disable_sni')            { $sni = '(disabled)' }
        if (Get-Prop $useTls 'skip_server_verification') { $verify = 'skip' } else { $verify = 'verify' }
    }

    $origins = @(foreach ($o in @(Get-Prop $s 'origin_servers')) { if ($o) { Get-OriginAddress $o } })

    $info = [pscustomobject]@{
        Namespace = $ns; Name = $name; Port = $port; Tls = $tls; Sni = $sni; Verify = $verify
        Origins = $origins; UsedBy = New-Object System.Collections.ArrayList
    }
    $script:PoolCache[$key] = $info
    Save-Raw $d ("pool_{0}_{1}.json" -f $ns, $name)
    return $info
}

function Get-AdvertiseMode($s) {
    if (Get-Prop $s 'advertise_on_public_default_vip') { return 'public-default-vip' }
    if (Get-Prop $s 'advertise_on_public')             { return 'public' }
    $ac = Get-Prop $s 'advertise_custom'
    if ($ac) {
        $names = foreach ($w in @(Get-Prop $ac 'advertise_where')) {
            if (-not $w) { continue }
            $st = Get-Prop $w 'site'; $vs = Get-Prop $w 'virtual_site'; $vv = Get-Prop $w 'virtual_site_with_vip'
            if ($vv)                                        { 'vip:' + (Get-Prop $vv 'ip') + '@' + (Get-Prop (Get-Prop $vv 'virtual_site') 'name') }
            elseif ($st -and (Get-Prop $st 'site'))         { $st.site.name }
            elseif ($vs -and (Get-Prop $vs 'virtual_site')) { 'vsite:' + $vs.virtual_site.name }
            else                                            { ($w.PSObject.Properties.Name -join ',') }
        }
        return 'custom:' + (@($names) -join ',')
    }
    if (Get-Prop $s 'do_not_advertise') { return 'none' }
    return '(unknown)'
}

function Get-CertInfo($s) {
    if (Get-Prop $s 'https_auto_cert') { return 'auto-cert' }
    $h = Get-Prop $s 'https'
    if ($h) {
        $tcp = Get-Prop $h 'tls_cert_params'
        if ($tcp) { return 'cert:' + ((@(Get-Prop $tcp 'certificates') | Where-Object { $_ } | ForEach-Object { $_.name }) -join ';') }
        if (Get-Prop $h 'tls_parameters') { return 'inline-cert' }
        return 'https(other)'
    }
    if (Get-Prop $s 'http') { return 'http-only' }
    return '(unknown)'
}

function Get-LbExtras($s) {
    # Best-effort list of LB-level security features that would widen on a merge
    $x = @()
    if (Get-Prop $s 'rate_limit')                      { $x += 'rate_limit' }
    if (Get-Prop $s 'api_rate_limit')                  { $x += 'api_rate_limit' }
    if (Get-Prop $s 'enable_malicious_user_detection') { $x += 'mum' }
    if (Get-Prop $s 'bot_defense')                     { $x += 'bot_defense' }
    $csrf = Get-Prop $s 'csrf_policy'
    if ($csrf -and -not (Get-Prop $csrf 'disabled'))   { $x += 'csrf' }
    $cors = Get-Prop $s 'cors_policy'
    if ($cors -and (Get-Prop $cors 'disabled') -ne $true) { $x += 'cors' }
    $wer = @(Get-Prop $s 'waf_exclusion_rules') | Where-Object { $_ }
    if ($wer.Count) { $x += "waf_excl_rules:$($wer.Count)" }
    $wx = Get-Prop $s 'waf_exclusion'
    if ($wx) {
        $pol = Get-Prop $wx 'waf_exclusion_policy'
        $inl = Get-Prop $wx 'waf_exclusion_inline_rules'
        if ($pol) { $x += "waf_excl_policy:$($pol.name)" }
        elseif ($inl) {
            $n = @(Get-Prop $inl 'rules' | Where-Object { $_ }).Count
            if ($n) { $x += "waf_excl_inline:$n" }
        }
    }
    $tc = @(Get-Prop $s 'trusted_clients') | Where-Object { $_ }
    if ($tc.Count) { $x += "trusted_clients:$($tc.Count)" }
    $bc = @(Get-Prop $s 'blocked_clients') | Where-Object { $_ }
    if ($bc.Count) { $x += "blocked_clients:$($bc.Count)" }
    if ($x.Count) { return ($x -join ',') } else { return '(none)' }
}

function New-Row($base, $extra) {
    # PS 5.1 cannot '+' two [ordered] dictionaries, so merge by hand
    $r = [ordered]@{}
    foreach ($k in $base.Keys)  { $r[$k] = $base[$k] }
    foreach ($k in $extra.Keys) { $r[$k] = $extra[$k] }
    return [pscustomobject]$r
}

function Invoke-ScopeOriginPools {
    $ns = $Namespace
    $criticalLBs = @(Get-Prop $Config 'criticalLBs')
    $focus      = @(Get-Prop $Config 'focusOrigins')

    # ---- 1. Origin pools in the namespace ----
    Write-Host "[1/3] Reading origin pools in '$ns'..."
    $poolList = Invoke-F5Get "/api/config/namespaces/$ns/origin_pools"
    foreach ($p in @($poolList.items)) { if ($p) { [void](Get-PoolInfo $ns $p.name) } }
    Write-Host ("      {0} pools" -f $script:PoolCache.Count)

    # ---- 2. HTTP LBs -> pools ----
    Write-Host "[2/3] Reading HTTP load balancers in '$ns'..."
    $lbList = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers"
    $rows = New-Object System.Collections.Generic.List[object]
    $lbCount = 0

    foreach ($l in @($lbList.items)) {
        if (-not $l) { continue }
        $lbCount++
        $d = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers/$($l.name)"
        $s = $d.spec

        # Pool references: default route pools + simple routes
        $refs = New-Object System.Collections.Generic.List[object]
        foreach ($r in @(Get-Prop $s 'default_route_pools')) {
            if (-not $r) { continue }
            $pr = Get-Prop $r 'pool'; $cr = Get-Prop $r 'cluster'
            if ($pr) {
                $pns = Get-Prop $pr 'namespace'; if (-not $pns) { $pns = $ns }
                $refs.Add([pscustomobject]@{ Ns = $pns; Name = $pr.name; Source = 'default' })
            }
            elseif ($cr) { $refs.Add([pscustomobject]@{ Ns = ''; Name = "(cluster:$($cr.name))"; Source = 'default' }) }
        }
        foreach ($rt in @(Get-Prop $s 'routes')) {
            $sr = Get-Prop $rt 'simple_route'
            if (-not $sr) { continue }
            foreach ($op in @(Get-Prop $sr 'origin_pools')) {
                if (-not $op) { continue }
                $pr = Get-Prop $op 'pool'; $cr = Get-Prop $op 'cluster'
                if ($pr) {
                    $pns = Get-Prop $pr 'namespace'; if (-not $pns) { $pns = $ns }
                    $refs.Add([pscustomobject]@{ Ns = $pns; Name = $pr.name; Source = 'route' })
                }
                elseif ($cr) { $refs.Add([pscustomobject]@{ Ns = ''; Name = "(cluster:$($cr.name))"; Source = 'route' }) }
            }
        }
        $uniq = @($refs | Group-Object { "$($_.Ns)/$($_.Name)" } | ForEach-Object {
            [pscustomobject]@{ Ns = $_.Group[0].Ns; Name = $_.Group[0].Name; Source = (($_.Group | ForEach-Object { $_.Source } | Select-Object -Unique) -join ';') }
        })

        # LB-level settings
        $waf = '(none)'
        $af  = Get-Prop $s 'app_firewall'
        if ($af) { $waf = $af.name } elseif (Get-Prop $s 'disable_waf') { $waf = '(disabled)' }

        $asp = Get-Prop $s 'active_service_policies'
        if     ($asp)                                           { $sp = (@(Get-Prop $asp 'policies') | Where-Object { $_ } | ForEach-Object { $_.name }) -join ';' }
        elseif (Get-Prop $s 'no_service_policies')              { $sp = '(none)' }
        elseif (Get-Prop $s 'service_policies_from_namespace')  { $sp = '(namespace default)' }
        else                                                    { $sp = '(unknown)' }

        $base = [ordered]@{
            LB              = $l.name
            Domains         = (@(Get-Prop $s 'domains') -join ';')
            Advertise       = (Get-AdvertiseMode $s)
            Cert            = (Get-CertInfo $s)
            WAF             = $waf
            ServicePolicies = $sp
            Extras          = (Get-LbExtras $s)
        }

        if ($uniq.Count -eq 0) {
            $rows.Add((New-Row $base ([ordered]@{ OriginPool = ''; PoolNamespace = ''; PoolSource = ''; OriginAddr = '(no pools)'; OriginKind = ''; Port = ''; Site = ''; TLS = ''; SNI = ''; Verify = '' })))
        }

        foreach ($ref in $uniq) {
            $pool = $null
            if ($ref.Ns) { $pool = Get-PoolInfo $ref.Ns $ref.Name }
            if (-not $pool) {
                $addr = if ($ref.Ns) { '(pool not readable)' } else { $ref.Name }
                $rows.Add((New-Row $base ([ordered]@{ OriginPool = $ref.Name; PoolNamespace = $ref.Ns; PoolSource = $ref.Source; OriginAddr = $addr; OriginKind = ''; Port = ''; Site = ''; TLS = ''; SNI = ''; Verify = '' })))
                continue
            }
            if (-not $pool.UsedBy.Contains($l.name)) { [void]$pool.UsedBy.Add($l.name) }
            foreach ($o in $pool.Origins) {
                $rows.Add((New-Row $base ([ordered]@{
                    OriginPool = $pool.Name; PoolNamespace = $pool.Namespace; PoolSource = $ref.Source
                    OriginAddr = $o.Addr; OriginKind = $o.Kind; Port = $pool.Port; Site = $o.Site
                    TLS = $pool.Tls; SNI = $pool.Sni; Verify = $pool.Verify
                })))
            }
        }

        Save-Raw $d ("lb_{0}.json" -f $l.name)
    }
    Write-Host ("      {0} load balancers, {1} mapping rows" -f $lbCount, $rows.Count)

    $rows | Sort-Object OriginAddr, LB |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'lb-origin-mapping.csv')

    # ---- Pool inventory (incl. unused pools) ----
    $inv = foreach ($p in ($script:PoolCache.Values | Where-Object { $_ })) {
        $used = (@($p.UsedBy) | Sort-Object) -join ';'
        foreach ($o in @($p.Origins)) {
            [pscustomobject]@{
                OriginPool = $p.Name; PoolNamespace = $p.Namespace; OriginAddr = $o.Addr; OriginKind = $o.Kind
                Port = $p.Port; Site = $o.Site; TLS = $p.Tls; SNI = $p.Sni; Verify = $p.Verify
                UsedByLBs = $used; Unused = ($p.UsedBy.Count -eq 0)
            }
        }
    }
    @($inv) | Sort-Object OriginAddr, OriginPool |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'origin-pools.csv')

    # ---- 3. Shared origins -> consolidation candidates ----
    Write-Host '[3/3] Grouping by origin address...'
    $valid = @($rows | Where-Object { $_.OriginKind -and $_.OriginKind -ne 'other' -and "$($_.OriginAddr)" -notlike '(*' })

    $summary = @($valid | Group-Object OriginAddr | Where-Object {
        @($_.Group | ForEach-Object { $_.LB } | Select-Object -Unique).Count -gt 1
    } | ForEach-Object {
        $g    = $_.Group
        $uLB  = @($g | ForEach-Object { $_.LB } | Select-Object -Unique)
        $uWAF = @($g | ForEach-Object { $_.WAF } | Select-Object -Unique)
        $uSP  = @($g | ForEach-Object { $_.ServicePolicies } | Select-Object -Unique)
        $uAdv = @($g | ForEach-Object { $_.Advertise } | Select-Object -Unique)
        $uExt = @($g | ForEach-Object { $_.Extras } | Select-Object -Unique)
        [pscustomobject]@{
            OriginAddr        = $_.Name
            Focus             = ($focus -contains $_.Name)
            LBCount           = $uLB.Count
            Ports             = (@($g | ForEach-Object { $_.Port } | Select-Object -Unique) -join ';')
            Sites             = (@($g | ForEach-Object { $_.Site } | Select-Object -Unique) -join ';')
            TLSModes          = (@($g | ForEach-Object { "$($_.TLS)/$($_.SNI)" } | Select-Object -Unique) -join ';')
            LBs               = ($uLB -join ';')
            Pools             = (@($g | ForEach-Object { $_.OriginPool } | Select-Object -Unique) -join ';')
            Domains           = (@($g | ForEach-Object { $_.Domains } | Select-Object -Unique) -join ';')
            WAFPolicies       = ($uWAF -join ';')
            ServicePolicies   = ($uSP -join ' | ')
            Certs             = (@($g | ForEach-Object { $_.Cert } | Select-Object -Unique) -join ';')
            Advertise         = ($uAdv -join ' | ')
            Extras            = ($uExt -join ' | ')
            SameWAF           = ($uWAF.Count -eq 1)
            SamePolicies      = ($uSP.Count -eq 1)
            SameAdvertise     = ($uAdv.Count -eq 1)
            SameExtras        = ($uExt.Count -eq 1)
            ContainsCriticalLB = [bool](@($uLB | Where-Object { $criticalLBs -contains $_ }).Count)
        }
    } | Sort-Object @{ Expression = 'Focus'; Descending = $true }, @{ Expression = 'LBCount'; Descending = $true })

    $summary | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'shared-origin-candidates.csv')

    Write-Host ''
    Write-Host ("Shared origins found: {0}" -f $summary.Count)
    $summary | Format-Table OriginAddr, Focus, LBCount, Ports, SameWAF, SamePolicies, SameAdvertise, ContainsCriticalLB, LBs -AutoSize | Out-String -Width 300 | Write-Host

    foreach ($f in $focus) {
        if (-not ($summary | Where-Object { $_.OriginAddr -eq $f })) {
            $hit = @($valid | Where-Object { $_.OriginAddr -eq $f } | ForEach-Object { $_.LB } | Select-Object -Unique)
            if ($hit.Count) { Write-Host "Focus $f : used by one LB only ($($hit -join ';'))" }
            else            { Write-Host "Focus $f : not found as a literal IP origin (may be referenced by DNS name - check origin-pools.csv)" }
        }
    }

    Write-Host ''
    Write-Host "Files written to $OutDir :"
    Write-Host '  lb-origin-mapping.csv, origin-pools.csv, shared-origin-candidates.csv, raw\*.json'
}
