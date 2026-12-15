# ---------------------------------------------------------------------------
# Scope: OriginTls - dot-sourced by Invoke-F5Audit.ps1   (READ-ONLY, GET only)
# For one HTTP LB:
#   - decodes the LB certificate(s) and chain (subject, issuer, serial, expiry, SHA256)
#   - lists each origin pool: origin, port, TLS level, SNI, server verification,
#     trusted CA list, HTTP idle timeout, connection timeout, health check
#   - decodes every trusted CA list and checks which chain issuers it anchors
#     (flags "trusted only via cross-sign" and missing roots)
#
# Needs from the caller: $Namespace, $OutDir, $LoadBalancer,
#   functions Invoke-F5Get, Get-Prop, Save-Raw
# PowerShell 5.1 compatible.
#
# Outputs in $OutDir:
#   lb-certificates.csv, origin-pools-tls.csv, trusted-ca.csv, raw\*.json
# ---------------------------------------------------------------------------

function ConvertFrom-StringUrl([string]$u) {
    # "string:///<base64>" -> decoded text ; returns $null for other schemes
    if (-not $u) { return $null }
    if ($u -notmatch '^string:///(.+)$') { return $null }
    try { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Matches[1])) } catch { return $null }
}

function Get-PemCerts([string]$text) {
    $out = @()
    if (-not $text) { return $out }
    $ms = [regex]::Matches($text, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')
    foreach ($m in $ms) {
        $b64 = ($m.Groups[1].Value -replace '\s', '')
        try {
            $raw = [Convert]::FromBase64String($b64)
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $raw)
            $sha = [Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)
            $out += [pscustomobject]@{
                Subject   = $c.Subject
                Issuer    = $c.Issuer
                Serial    = $c.SerialNumber
                NotBefore = $c.NotBefore.ToString('yyyy-MM-dd')
                NotAfter  = $c.NotAfter.ToString('yyyy-MM-dd')
                DaysLeft  = [int]($c.NotAfter - (Get-Date)).TotalDays
                SelfSigned = ($c.Subject -eq $c.Issuer)
                SHA256    = (($sha | ForEach-Object { $_.ToString('X2') }) -join ':')
            }
        }
        catch { Write-Warning "Could not decode a certificate: $_" }
    }
    return $out
}

# Find every "string:///..." value in an object that decodes to PEM certificates
function Find-PemInObject($node) {
    $found = @()
    if ($null -eq $node) { return $found }
    if ($node -is [string]) {
        $t = ConvertFrom-StringUrl $node
        if ($t -and $t -match 'BEGIN CERTIFICATE') { $found += , $t }
        return $found
    }
    if ($node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $node.PSObject.Properties) {
            if ($p.Name -match 'private_key|secret|blindfold') { continue }
            $found += Find-PemInObject $p.Value
        }
        return $found
    }
    if ($node -is [System.Collections.IEnumerable]) { foreach ($i in $node) { $found += Find-PemInObject $i } }
    return $found
}

function Get-CN([string]$dn) {
    if ($dn -match 'CN=([^,]+)') { return $Matches[1].Trim() }
    return $dn
}

function Invoke-ScopeOriginTls {
    if (-not $LoadBalancer) { throw '-LoadBalancer is required for -Scope OriginTls' }
    $ns = $Namespace

    # ---- 1. LB + certificates ----
    Write-Host "[1/3] Reading LB $LoadBalancer and its certificates..."
    $lb = Invoke-F5Get "/api/config/namespaces/$ns/http_loadbalancers/$LoadBalancer"
    Save-Raw $lb ("lb_{0}.json" -f $LoadBalancer)
    $s = $lb.spec
    Write-Host ("      Domains: {0}" -f (@(Get-Prop $s 'domains') -join ', '))

    $lbCerts = New-Object System.Collections.Generic.List[object]
    $https = Get-Prop $s 'https'
    $certRefs = @()
    if ($https) { $tcp = Get-Prop $https 'tls_cert_params'; if ($tcp) { $certRefs = @(Get-Prop $tcp 'certificates') | Where-Object { $_ } } }
    if ($null -ne (Get-Prop $s 'https_auto_cert')) { Write-Host '      LB uses an auto-certificate (no uploaded cert object).' }
    foreach ($cr in $certRefs) {
        $cns = Get-Prop $cr 'namespace'; if (-not $cns) { $cns = $ns }
        try { $co = Invoke-F5Get "/api/config/namespaces/$cns/certificates/$($cr.name)" }
        catch { Write-Warning "certificate $cns/$($cr.name) could not be read: $_"; continue }
        Save-Raw $co ("cert_{0}_{1}.json" -f $cns, $cr.name)
        $lvl = 0
        foreach ($pem in (Find-PemInObject $co.spec)) {
            foreach ($c in (Get-PemCerts $pem)) {
                $c | Add-Member CertObject $cr.name; $c | Add-Member Level $lvl; $lvl++
                $lbCerts.Add($c)
            }
        }
        $usedBy = (@(Get-Prop $co.spec 'http_loadbalancers') | Where-Object { $_ } | ForEach-Object { $_.name }) -join ', '
        if ($usedBy) { Write-Host ("      Certificate '{0}' is used by LBs: {1}" -f $cr.name, $usedBy) }
        # The chain is a separate object (certificate_chain) in F5 XC
        $chRef = Get-Prop $co.spec 'certificate_chain'
        if ($chRef -and (Get-Prop $chRef 'name')) {
            $chns = Get-Prop $chRef 'namespace'; if (-not $chns) { $chns = $cns }
            try {
                $ch = Invoke-F5Get "/api/config/namespaces/$chns/certificate_chains/$($chRef.name)"
                Save-Raw $ch ("certchain_{0}_{1}.json" -f $chns, $chRef.name)
                Write-Host ("      Chain object: {0}" -f $chRef.name)
                foreach ($pem in (Find-PemInObject $ch.spec)) {
                    foreach ($c in (Get-PemCerts $pem)) {
                        $c | Add-Member CertObject ("chain:" + $chRef.name); $c | Add-Member Level $lvl; $lvl++
                        $lbCerts.Add($c)
                    }
                }
            }
            catch { Write-Warning "certificate chain $chns/$($chRef.name) could not be read: $_" }
        }
        else { Write-Host ("      Certificate '{0}' has NO chain object attached" -f $cr.name) -ForegroundColor Yellow }
    }
    $lbCerts | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'lb-certificates.csv')

    # ---- 2. Origin pools ----
    Write-Host '[2/3] Reading origin pools...'
    $refs = @()
    foreach ($r in @(Get-Prop $s 'default_route_pools')) { $pr = Get-Prop $r 'pool'; if ($pr) { $refs += $pr } }
    foreach ($rt in @(Get-Prop $s 'routes')) {
        $sr = Get-Prop $rt 'simple_route'
        if ($sr) { foreach ($op in @(Get-Prop $sr 'origin_pools')) { $pr = Get-Prop $op 'pool'; if ($pr) { $refs += $pr } } }
    }
    $seen = @{}
    $poolRows = New-Object System.Collections.Generic.List[object]
    $caRefs = @{}
    foreach ($pr in $refs) {
        $pns = Get-Prop $pr 'namespace'; if (-not $pns) { $pns = $ns }
        $key = "$pns/$($pr.name)"; if ($seen.ContainsKey($key)) { continue }; $seen[$key] = $true
        try { $pd = Invoke-F5Get "/api/config/namespaces/$pns/origin_pools/$($pr.name)" }
        catch { Write-Warning "pool $key could not be read: $_"; continue }
        Save-Raw $pd ("pool_{0}_{1}.json" -f $pns, $pr.name)
        $ps = $pd.spec

        $origins = @(foreach ($o in @(Get-Prop $ps 'origin_servers')) { if ($o) { (Get-OriginAddress $o).Addr } }) -join ';'
        $tls = 'no_tls'; $level = ''; $sni = ''; $verify = ''; $ca = ''
        $ut = Get-Prop $ps 'use_tls'
        if ($ut) {
            $tls = 'tls'
            $tc = Get-Prop $ut 'tls_config'
            if ($tc) { foreach ($k in 'default_security', 'medium_security', 'low_security', 'custom_security') { if ($null -ne (Get-Prop $tc $k)) { $level = $k } } }
            if (Get-Prop $ut 'sni') { $sni = $ut.sni } elseif ($null -ne (Get-Prop $ut 'use_host_header_as_sni')) { $sni = '(host header)' } elseif ($null -ne (Get-Prop $ut 'disable_sni')) { $sni = '(disabled)' }
            $usv = Get-Prop $ut 'use_server_verification'
            if ($usv) {
                $tca = Get-Prop $usv 'trusted_ca'
                if ($tca) {
                    $tns = Get-Prop $tca 'namespace'; if (-not $tns) { $tns = $ns }
                    $ca = $tca.name; $verify = "verify (CA list: $ca)"; $caRefs["$tns/$ca"] = $true
                }
                elseif ($null -ne (Get-Prop $usv 'volterra_trusted_ca')) { $verify = 'verify (F5 default CA bundle)' }
                else { $verify = 'verify' }
            }
            elseif ($null -ne (Get-Prop $ut 'skip_server_verification')) { $verify = 'SKIP' }
        }
        $ao = Get-Prop $ps 'advanced_options'
        $hcNames = (@(Get-Prop $ps 'healthcheck') | Where-Object { $_ } | ForEach-Object { $_.name }) -join ';'
        $hcInfo = ''
        foreach ($h in @(Get-Prop $ps 'healthcheck') | Where-Object { $_ }) {
            $hns = Get-Prop $h 'namespace'; if (-not $hns) { $hns = $ns }
            try {
                $hd = Invoke-F5Get "/api/config/namespaces/$hns/healthchecks/$($h.name)"; Save-Raw $hd ("hc_{0}_{1}.json" -f $hns, $h.name)
                $hs = $hd.spec; $hh = Get-Prop $hs 'http_health_check'
                $hcInfo = "{0} path={1} interval={2}s timeout={3}s" -f $h.name, (Get-Prop $hh 'path'), (Get-Prop $hs 'interval'), (Get-Prop $hs 'timeout')
            } catch { $hcInfo = "$($h.name) (not readable)" }
        }
        $poolRows.Add([pscustomobject]@{
            Pool = $pr.name; Origins = $origins; Port = (Get-Prop $ps 'port'); TLS = $tls; TlsLevel = $level; SNI = $sni
            ServerVerification = $verify
            HttpIdleTimeoutMs = (Get-Prop $ao 'http_idle_timeout'); ConnectTimeoutMs = (Get-Prop $ao 'connection_timeout')
            HealthCheck = $(if ($hcInfo) { $hcInfo } else { $hcNames })
        })
    }
    $poolRows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'origin-pools-tls.csv')

    # ---- 3. Trusted CA lists vs the certificate chain ----
    Write-Host '[3/3] Reading trusted CA lists...'
    $caRows = New-Object System.Collections.Generic.List[object]
    foreach ($k in $caRefs.Keys) {
        $tns, $tname = $k.Split('/', 2)
        try { $cd = Invoke-F5Get "/api/config/namespaces/$tns/trusted_ca_lists/$tname" }
        catch { Write-Warning "trusted CA list $k could not be read: $_"; continue }
        Save-Raw $cd ("trustedca_{0}_{1}.json" -f $tns, $tname)
        foreach ($pem in (Find-PemInObject $cd.spec)) {
            foreach ($c in (Get-PemCerts $pem)) { $c | Add-Member CaList $tname; $caRows.Add($c) }
        }
    }
    $caRows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'trusted-ca.csv')

    # Anchor analysis: for each chain level, is its issuer (or the cert itself) in the CA list?
    $analysis = @()
    if ($lbCerts.Count -and $caRows.Count) {
        $caSubjects = @($caRows | ForEach-Object { $_.Subject })
        foreach ($c in ($lbCerts | Sort-Object Level)) {
            $issuerTrusted = $caSubjects -contains $c.Issuer
            $selfTrusted = $caSubjects -contains $c.Subject
            $analysis += [pscustomobject]@{
                Level = $c.Level; Cert = (Get-CN $c.Subject); IssuedBy = (Get-CN $c.Issuer)
                IssuerInCaList = $issuerTrusted; CertInCaList = $selfTrusted
            }
        }
    }

    # ---- Console ----
    Write-Host ''
    Write-Host '===== LB certificate chain (what F5 presents) ====='
    if ($lbCerts.Count) {
        $lbCerts | Sort-Object Level | Format-Table Level, CertObject, @{n='Subject';e={Get-CN $_.Subject}}, @{n='Issuer';e={Get-CN $_.Issuer}}, Serial, NotAfter, DaysLeft -AutoSize | Out-String -Width 300 | Write-Host
        Write-Host ("Leaf SHA256: {0}" -f (@($lbCerts | Where-Object { $_.Level -eq 0 })[0].SHA256))
    } else { Write-Host '(no uploaded certificate found on the LB)' }
    Write-Host ''
    Write-Host '===== Origin pools ====='
    $poolRows | Format-List | Out-String -Width 300 | Write-Host
    Write-Host '===== Trusted CA list contents ====='
    if ($caRows.Count) { $caRows | Format-Table CaList, @{n='Subject';e={Get-CN $_.Subject}}, @{n='Issuer';e={Get-CN $_.Issuer}}, SelfSigned, NotAfter, DaysLeft -AutoSize | Out-String -Width 300 | Write-Host }
    else { Write-Host '(no trusted CA list in use, or not readable)' }

    if ($analysis.Count) {
        Write-Host '===== Does the CA list anchor the chain? ====='
        $analysis | Format-Table -AutoSize | Out-String -Width 300 | Write-Host
        $leafIssuerLevel = @($analysis | Where-Object { $_.Level -eq 1 })
        $firstAnchor = @($analysis | Where-Object { $_.IssuerInCaList -or $_.CertInCaList } | Sort-Object Level | Select-Object -First 1)
        if (-not $firstAnchor) {
            Write-Host 'RESULT: NO certificate in the chain is anchored by the CA list -> server verification would FAIL.' -ForegroundColor Red
        }
        else {
            $a = $firstAnchor[0]
            $topLevel = ($analysis | Measure-Object Level -Maximum).Maximum
            Write-Host ("RESULT: chain is anchored at level {0} ({1} issued by {2})." -f $a.Level, $a.Cert, $a.IssuedBy)
            $rootOfIntermediate = @($analysis | Where-Object { $_.Level -eq 1 })
            if ($rootOfIntermediate.Count -and -not ($rootOfIntermediate[0].IssuerInCaList -or $rootOfIntermediate[0].CertInCaList)) {
                Write-Host ("WARNING: the intermediate's own root '{0}' is NOT in the CA list - validation depends on the server also sending the cross-sign certificate(s)." -f $rootOfIntermediate[0].IssuedBy) -ForegroundColor Yellow
            }
        }
        Write-Host ''
    }
    Write-Host "Files written to $OutDir :"
    Write-Host '  lb-certificates.csv, origin-pools-tls.csv, trusted-ca.csv, raw\*.json'
}
