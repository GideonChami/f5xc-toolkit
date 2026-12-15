# ---------------------------------------------------------------------------
# Scope: AccessLogs - dot-sourced by Invoke-F5Audit.ps1
# Pulls HTTP LB access logs for the last N hours (scroll / paging) and summarizes:
#   - per F5 site (src_site): total, 2xx/3xx, 4xx, 5xx, 503, connection_failure, % failed
#   - 503 / 5xx details: rsp_code_details x dst_ip x site
#   - per hour: total vs. 503
#
# Needs from the caller: $Namespace, $OutDir, $LoadBalancer, $Hours, $MaxRecords,
#   optional $Since (start date instead of -Hours), $SrcIp (one IP or a comma list) and/or $SrcIpFile
#   (text file, one IP per line, '#' comments allowed) = per-client report for those IPs,
#   functions Invoke-F5Post (log query), Get-Prop
# The log API is queried with POST, but it is a read-only query - nothing is changed.
# PowerShell 5.1 compatible.
#
# Outputs in $OutDir:
#   access-logs.csv            selected fields, one row per request
#   summary-by-site.csv        per src_site
#   summary-5xx-details.csv    rsp_code + rsp_code_details + dst_ip + src_site counts
#   summary-by-hour.csv        per hour (local time)
#   raw\access_logs.jsonl      every log record as returned by the API
#   raw\log-keys.txt           all field names seen (for further analysis)
#   src-ips-summary.csv        (with -SrcIp/-SrcIpFile) per client IP: requests, first/last seen, status codes
#   src-ips-by-day.csv         (with -SrcIp/-SrcIpFile) per client IP x day x status
# ---------------------------------------------------------------------------

function ConvertTo-LogRecord($item) {
    if ($item -is [string]) { return ($item | ConvertFrom-Json) }
    return $item
}

function Get-LogTime($r) {
    foreach ($k in '@timestamp', 'time', 'timestamp') {
        $v = Get-Prop $r $k
        if ($v) { try { return ([datetime]$v).ToLocalTime() } catch { } }
    }
    return $null
}

function Get-SrcIpList {
    # -SrcIp "a,b c" and/or -SrcIpFile (one IP per line, text after the IP or after '#' is ignored)
    $l = New-Object System.Collections.Generic.List[string]
    if ($SrcIp) { foreach ($x in ($SrcIp -split '[,;\s]+')) { if ($x) { $l.Add($x.Trim()) } } }
    if ($SrcIpFile) {
        if (-not (Test-Path $SrcIpFile)) { throw "SrcIpFile not found: $SrcIpFile" }
        foreach ($line in (Get-Content $SrcIpFile)) {
            $t = ($line -split '#')[0].Trim()
            if ($t -match '^(\d{1,3}(\.\d{1,3}){3})') { $l.Add($Matches[1]) }
        }
    }
    return @($l | Select-Object -Unique)
}

function Invoke-ScopeAccessLogs {
    if (-not $LoadBalancer) { throw "-LoadBalancer is required for -Scope AccessLogs (e.g. -LoadBalancer app1-external-lb)" }
    $ns    = $Namespace
    $vh    = "ves-io-http-loadbalancer-$LoadBalancer"
    $end   = (Get-Date).ToUniversalTime()
    if ($Since) { $start = ([datetime]::Parse($Since)).ToUniversalTime() } else { $start = $end.AddHours(-$Hours) }
    $winText = if ($Since) { "since $Since" } else { "last $Hours h" }
    # Tenant log retention is 8 days (API: "outside of maximum supported data retention period of 8 days")
    $oldest = $end.AddDays(-8).AddMinutes(10)
    if ($start -lt $oldest) {
        Write-Warning ("Requested start {0} is older than the 8-day log retention - starting at {1} (local) instead." -f $start.ToLocalTime().ToString('yyyy-MM-dd HH:mm'), $oldest.ToLocalTime().ToString('yyyy-MM-dd HH:mm'))
        $start = $oldest; $winText = "$winText (clamped to 8-day retention)"
    }
    $fmt   = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    $ipList = @(Get-SrcIpList)

    Write-Host "[1/3] Querying access logs for $vh, $winText ($($start.ToString($fmt)) -> $($end.ToString($fmt)) UTC)..."

    $query = "{vh_name=`"$vh`"}"
    if ($ipList.Count -ge 1 -and $ipList.Count -le 60) {
        # server-side filter on the client IP; falls back to the full LB query if the API rejects it
        $re = $ipList -join '|'   # dots unescaped on purpose (may over-match); rows are filtered exactly below
        $query = "{vh_name=`"$vh`", src_ip=~`"$re`"}"
        Write-Host ("      filtering on {0} client IP(s)" -f $ipList.Count)
    }
    $rawDir = Join-Path $OutDir 'raw'
    if (-not (Test-Path $rawDir)) { New-Item -ItemType Directory -Path $rawDir | Out-Null }
    $jsonl = Join-Path $rawDir 'access_logs.jsonl'
    $sw = New-Object System.IO.StreamWriter($jsonl, $false, (New-Object System.Text.UTF8Encoding($false)))

    # The window is queried in 24 h slices: long windows are rejected by the log API, and a slice
    # that is outside the log retention is reported and skipped instead of failing the whole run.
    $records = New-Object System.Collections.Generic.List[object]
    $keys = @{}
    $useFilter = ($query -match 'src_ip')
    $rejected = New-Object System.Collections.Generic.List[string]
    $plainQuery = "{vh_name=`"$vh`"}"
    $cs = $start
    try {
        while ($cs -lt $end -and $records.Count -lt $MaxRecords) {
            $ce = $cs.AddHours(24); if ($ce -gt $end) { $ce = $end }
            $body = @{ namespace = $ns; query = $(if ($useFilter) { $query } else { $plainQuery })
                       start_time = $cs.ToString($fmt); end_time = $ce.ToString($fmt); sort = 'DESCENDING'; limit = 500; scroll = $true }
            $resp = $null
            try { $resp = Invoke-F5Post "/api/data/namespaces/$ns/access_logs" $body }
            catch {
                $err = "$_"
                if ($useFilter -and $err -notmatch 'retention') {
                    Write-Warning "IP filter not accepted by the API - querying the whole LB and filtering locally. ($err)"
                    $useFilter = $false; $body.query = $plainQuery
                    try { $resp = Invoke-F5Post "/api/data/namespaces/$ns/access_logs" $body } catch { $err = "$_"; $resp = $null }
                }
                if (-not $resp) {
                    $rejected.Add(("{0} -> {1}: {2}" -f $cs.ToString($fmt), $ce.ToString($fmt), $err))
                    Write-Warning ("slice {0} rejected: {1}" -f $cs.ToLocalTime().ToString('yyyy-MM-dd HH:mm'), $err)
                    $cs = $ce; continue
                }
            }
            $total = Get-Prop $resp 'total_hits'
            $kept = 0; $seen = 0
            while ($true) {
                $logs = @(Get-Prop $resp 'logs')
                if ($logs.Count -eq 0 -or ($logs.Count -eq 1 -and $null -eq $logs[0])) { break }
                foreach ($l in $logs) {
                    if ($null -eq $l) { continue }
                    $seen++
                    $r = ConvertTo-LogRecord $l
                    if ($ipList.Count -and $ipList -notcontains "$(Get-Prop $r 'src_ip')") { continue }
                    $records.Add($r); $kept++
                    foreach ($p in $r.PSObject.Properties.Name) { $keys[$p] = $true }
                    $sw.WriteLine(($r | ConvertTo-Json -Depth 10 -Compress))
                }
                if ($records.Count -ge $MaxRecords) { Write-Warning "Stopped at -MaxRecords $MaxRecords"; break }
                $sid = Get-Prop $resp 'scroll_id'
                if (-not $sid) { break }
                $resp = Invoke-F5Post "/api/data/namespaces/$ns/access_logs/scroll" @{ namespace = $ns; scroll_id = $sid }
            }
            Write-Host ("      {0} -> {1}: API hits {2}, read {3}, kept {4} (total kept {5})" -f $cs.ToLocalTime().ToString('MM-dd HH:mm'), $ce.ToLocalTime().ToString('MM-dd HH:mm'), $total, $seen, $kept, $records.Count)
            $cs = $ce
        }
    }
    finally { $sw.Close() }
    if ($rejected.Count) {
        $rejected | Set-Content -Path (Join-Path $rawDir 'rejected-slices.txt') -Encoding UTF8
        Write-Warning ("{0} slice(s) rejected by the API (often: older than the log retention) - see raw\rejected-slices.txt" -f $rejected.Count)
    }

    ($keys.Keys | Sort-Object) | Set-Content -Path (Join-Path $rawDir 'log-keys.txt') -Encoding UTF8
    Write-Host ("      {0} records collected" -f $records.Count)
    if ($records.Count -eq 0) {
        if (-not $ipList.Count) { Write-Warning 'No records returned - check the LB name and time window.'; return }
        Write-Warning 'No records from the listed IPs in this window.'
    }

    # ---- 2. Flatten selected fields ----
    Write-Host '[2/3] Building request table...'
    $rows = foreach ($r in $records) {
        $t = Get-LogTime $r
        [pscustomobject]@{
            Time             = if ($t) { $t.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            Hour             = if ($t) { $t.ToString('yyyy-MM-dd HH:00') } else { '' }
            SrcSite          = Get-Prop $r 'src_site'
            DstSite          = Get-Prop $r 'dst_site'
            SrcIP            = Get-Prop $r 'src_ip'
            Country          = Get-Prop $r 'country'
            Host             = Get-Prop $r 'authority'
            Method           = Get-Prop $r 'method'
            Path             = Get-Prop $r 'req_path'
            RspCode          = "$(Get-Prop $r 'rsp_code')"
            RspCodeDetails   = Get-Prop $r 'rsp_code_details'
            ResponseFlags    = Get-Prop $r 'response_flags'
            DstIP            = Get-Prop $r 'dst_ip'
            UpstreamCluster  = Get-Prop $r 'upstream_cluster'
            TotalDurationSec = Get-Prop $r 'total_duration_seconds'
            UserAgent        = Get-Prop $r 'user_agent'
            ReqId            = Get-Prop $r 'req_id'
        }
    }
    $rows = @($rows | Sort-Object Time)
    if ($rows.Count) { Write-Host ("      oldest record: {0}   newest record: {1} (local time)" -f $rows[0].Time, $rows[-1].Time) }
    if ($ipList.Count) { $rows = @($rows | Where-Object { $ipList -contains $_.SrcIP }) }
    $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'access-logs.csv')

    # ---- 3. Summaries ----
    Write-Host '[3/3] Summarizing...'
    $bySite = $rows | Group-Object SrcSite | ForEach-Object {
        $g = $_.Group
        $n503 = @($g | Where-Object { $_.RspCode -eq '503' }).Count
        $cf   = @($g | Where-Object { "$($_.RspCodeDetails)" -match 'connection_failure' }).Count
        $ok   = @($g | Where-Object { $_.RspCode -match '^[23]' }).Count
        [pscustomobject]@{
            SrcSite           = if ($_.Name) { $_.Name } else { '(none)' }
            Total             = $g.Count
            OK_2xx_3xx        = $ok
            Err_4xx           = @($g | Where-Object { $_.RspCode -match '^4' }).Count
            Err_5xx           = @($g | Where-Object { $_.RspCode -match '^5' }).Count
            Err_503           = $n503
            ConnectionFailure = $cf
            Pct503            = if ($g.Count) { [math]::Round(100 * $n503 / $g.Count, 1) } else { 0 }
            DstIPs            = (@($g | ForEach-Object { $_.DstIP } | Where-Object { $_ } | Select-Object -Unique) -join ';')
        }
    } | Sort-Object Err_503 -Descending
    $bySite | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'summary-by-site.csv')

    $det = $rows | Where-Object { $_.RspCode -match '^5' } |
        Group-Object RspCode, RspCodeDetails, DstIP, SrcSite | ForEach-Object {
            $f = $_.Group[0]
            [pscustomobject]@{ Count = $_.Count; RspCode = $f.RspCode; RspCodeDetails = $f.RspCodeDetails; DstIP = $f.DstIP; SrcSite = $f.SrcSite }
        } | Sort-Object Count -Descending
    @($det) | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'summary-5xx-details.csv')

    $byHour = $rows | Group-Object Hour | ForEach-Object {
        [pscustomobject]@{
            Hour    = $_.Name
            Total   = $_.Count
            Err_503 = @($_.Group | Where-Object { $_.RspCode -eq '503' }).Count
        }
    } | Sort-Object Hour
    $byHour | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'summary-by-hour.csv')

    # ---- Optional: client IP report (-SrcIp / -SrcIpFile) ----
    if ($ipList.Count) {
        $sum = foreach ($ip in $ipList) {
            $m = @($rows | Where-Object { $_.SrcIP -eq $ip })
            $ok = @($m | Where-Object { $_.RspCode -match '^[23]' }).Count
            $codes = (@($m | Group-Object RspCode, RspCodeDetails | Sort-Object Count -Descending | ForEach-Object { "{0}x {1}" -f $_.Count, ($_.Name -replace ', ', '/') }) -join '; ')
            [pscustomobject]@{
                SrcIP = $ip; Requests = $m.Count; OK_2xx_3xx = $ok; NotOK = ($m.Count - $ok)
                FirstSeen = $(if ($m.Count) { $m[0].Time } else { '' }); LastSeen = $(if ($m.Count) { $m[-1].Time } else { '' })
                LastOK = $(if ($ok) { (@($m | Where-Object { $_.RspCode -match '^[23]' }) | Select-Object -Last 1).Time } else { '' })
                Codes = $codes
            }
        }
        $sum = @($sum)
        $sum | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'src-ips-summary.csv')
        $byDay = $rows | Group-Object { $_.SrcIP }, { $_.Time.Substring(0, 10) }, RspCode, RspCodeDetails | ForEach-Object {
            $f = $_.Group[0]
            [pscustomobject]@{ SrcIP = $f.SrcIP; Day = $f.Time.Substring(0, 10); RspCode = $f.RspCode; RspCodeDetails = $f.RspCodeDetails; Count = $_.Count }
        } | Sort-Object SrcIP, Day
        @($byDay) | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'src-ips-by-day.csv')

        Write-Host ''
        Write-Host ("===== {0} client IP(s) on {1}, {2} =====" -f $ipList.Count, $LoadBalancer, $winText)
        $sum | Format-Table SrcIP, Requests, OK_2xx_3xx, NotOK, FirstSeen, LastSeen, LastOK, Codes -AutoSize | Out-String -Width 400 | Write-Host
        Write-Host 'All listed IPs together, per day:'
        $rows | Group-Object { $_.Time.Substring(0, 10) } | Sort-Object Name | ForEach-Object {
            [pscustomobject]@{ Day = $_.Name; Requests = $_.Count
                OK = @($_.Group | Where-Object { $_.RspCode -match '^[23]' }).Count
                Codes = (@($_.Group | Group-Object RspCode, RspCodeDetails | Sort-Object Count -Descending | ForEach-Object { "{0}x {1}" -f $_.Count, ($_.Name -replace ', ', '/') }) -join '; ') }
        } | Format-Table Day, Requests, OK, Codes -AutoSize | Out-String -Width 400 | Write-Host
        if ($rows.Count) {
            Write-Host 'Last 10 requests from the listed IPs:'
            $rows | Select-Object -Last 10 | Format-Table Time, SrcIP, Host, Method, Path, RspCode, RspCodeDetails -AutoSize | Out-String -Width 400 | Write-Host
        }
        Write-Host 'Files: src-ips-summary.csv, src-ips-by-day.csv'
        Write-Host ''
    }

    # ---- Console ----
    $tot503 = @($rows | Where-Object { $_.RspCode -eq '503' }).Count
    Write-Host ''
    Write-Host ("Requests: {0}   503: {1}" -f $rows.Count, $tot503)
    Write-Host ''
    Write-Host 'By F5 site:'
    $bySite | Format-Table SrcSite, Total, OK_2xx_3xx, Err_503, ConnectionFailure, Pct503, DstIPs -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host '5xx details (top 15):'
    @($det | Select-Object -First 15) | Format-Table Count, RspCode, RspCodeDetails, DstIP, SrcSite -AutoSize | Out-String -Width 300 | Write-Host
    Write-Host "Files written to $OutDir :"
    Write-Host '  access-logs.csv, summary-by-site.csv, summary-5xx-details.csv, summary-by-hour.csv, raw\access_logs.jsonl'
}
