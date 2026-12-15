# ---------------------------------------------------------------------------
# Scope: AuditLogs - dot-sourced by Invoke-F5Audit.ps1
# Who changed what: reads the tenant audit log (config API calls made in the Console or by API)
# for a time window and keeps the entries whose request mentions -ObjectName
# (e.g. an IP prefix set, a service policy or an LB name).
# For IP prefix sets / service policies it also lists which prefixes / sets each change added or removed.
#
# Needs from the caller: $Namespace, $OutDir, $Hours, $Since, $ObjectName, $MaxRecords,
#   functions Invoke-F5Post, Get-Prop
# The audit-log API is queried with POST (read-only query). Queried in 24 h slices.
# PowerShell 5.1 compatible.
#
# Outputs in $OutDir:
#   audit-changes.csv          one row per matching API call: time, user, method, path, result, prefixes added/removed
#   raw\audit_<n>_<method>.json  request body of each matching change (as logged)
#   raw\audit_logs.jsonl       every matching record as returned
# ---------------------------------------------------------------------------

function Get-AuditField($r, [string[]]$names) {
    foreach ($n in $names) { $v = Get-Prop $r $n; if ($null -ne $v -and "$v" -ne '') { return $v } }
    return ''
}

function Get-PrefixesFromBody($b) {
    # Returns prefixes / set names found in a logged request body (string or object)
    if ($null -eq $b -or "$b" -eq '') { return @() }
    $txt = if ($b -is [string]) { $b } else { $b | ConvertTo-Json -Depth 30 -Compress }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($txt, '\b\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?\b')) { $out.Add($m.Value) }
    return @($out | Select-Object -Unique)
}

function Invoke-ScopeAuditLogs {
    if (-not $ObjectName) { throw '-ObjectName is required for -Scope AuditLogs (e.g. -ObjectName app1-allowed-ips)' }
    $end   = (Get-Date).ToUniversalTime()
    if ($Since) { $start = ([datetime]::Parse($Since)).ToUniversalTime() } else { $start = $end.AddHours(-$Hours) }
    $fmt   = 'yyyy-MM-ddTHH:mm:ss.fffZ'
    Write-Host ("[1/2] Reading audit logs ({0} -> {1} UTC), keeping entries that mention '{2}' ..." -f $start.ToString($fmt), $end.ToString($fmt), $ObjectName)

    $rawDir = Join-Path $OutDir 'raw'
    if (-not (Test-Path $rawDir)) { New-Item -ItemType Directory -Path $rawDir | Out-Null }
    $sw = New-Object System.IO.StreamWriter((Join-Path $rawDir 'audit_logs.jsonl'), $false, (New-Object System.Text.UTF8Encoding($false)))
    $hits = New-Object System.Collections.Generic.List[object]
    $nsList = @($Namespace, 'system') | Select-Object -Unique
    $total = 0
    try {
        foreach ($ns in $nsList) {
            $cs = $start
            while ($cs -lt $end) {
                $ce = $cs.AddHours(24); if ($ce -gt $end) { $ce = $end }
                $body = @{ namespace = $ns; query = '{}'; start_time = $cs.ToString($fmt); end_time = $ce.ToString($fmt); sort = 'ASCENDING'; limit = 500; scroll = $true }
                $resp = $null
                try { $resp = Invoke-F5Post "/api/data/namespaces/$ns/audit_logs" $body }
                catch {
                    $e = "$_"
                    if ($e -match 'retention period of (\d+) days') { $msg = "older than the audit retention ($($Matches[1]) days)" } else { $msg = $e }
                    Write-Warning ("audit slice {0} ns {1} skipped: {2}" -f $cs.ToLocalTime().ToString('yyyy-MM-dd'), $ns, $msg)
                    $cs = $ce; continue
                }
                while ($resp) {
                    $logs = @(Get-Prop $resp 'logs')
                    if ($logs.Count -eq 0 -or ($logs.Count -eq 1 -and $null -eq $logs[0])) { break }
                    foreach ($l in $logs) {
                        if ($null -eq $l) { continue }
                        $total++
                        $txt = if ($l -is [string]) { $l } else { $l | ConvertTo-Json -Depth 30 -Compress }
                        if ($txt -notmatch [regex]::Escape($ObjectName)) { continue }
                        $r = if ($l -is [string]) { $l | ConvertFrom-Json } else { $l }
                        $hits.Add($r); $sw.WriteLine($txt)
                    }
                    if ($total -ge $MaxRecords) { Write-Warning "Stopped at -MaxRecords $MaxRecords"; break }
                    $sid = Get-Prop $resp 'scroll_id'
                    if (-not $sid) { break }
                    $resp = Invoke-F5Post "/api/data/namespaces/$ns/audit_logs/scroll" @{ namespace = $ns; scroll_id = $sid }
                }
                $cs = $ce
            }
        }
    }
    finally { $sw.Close() }
    Write-Host ("      audit records read: {0}, mentioning '{1}': {2}" -f $total, $ObjectName, $hits.Count)

    Write-Host '[2/2] Building change list ...'
    $rows = New-Object System.Collections.Generic.List[object]
    $prev = $null; $n = 0
    $sorted = @($hits | Sort-Object { "$(Get-AuditField $_ @('time','@timestamp','timestamp'))" })
    foreach ($r in $sorted) {
        $n++
        $method = "$(Get-AuditField $r @('method','req_method','operation'))"
        $reqBody = Get-AuditField $r @('req_body','request_body','body')
        $pfx = @(Get-PrefixesFromBody $reqBody)
        $added = ''; $removed = ''
        if ($pfx.Count -and $method -match 'PUT|POST|REPLACE|CREATE') {
            if ($null -ne $prev) {
                $added   = (@($pfx  | Where-Object { $prev -notcontains $_ }) -join ' ')
                $removed = (@($prev | Where-Object { $pfx  -notcontains $_ }) -join ' ')
            } else { $added = '(first body seen - no earlier version in window)' }
            $prev = $pfx
        }
        if ($reqBody) {
            $bodyTxt = if ($reqBody -is [string]) { $reqBody } else { $reqBody | ConvertTo-Json -Depth 30 }
            Set-Content -Path (Join-Path $rawDir ("audit_{0:000}_{1}.json" -f $n, ($method -replace '[^A-Za-z]', ''))) -Value $bodyTxt -Encoding UTF8
        }
        $t = "$(Get-AuditField $r @('time','@timestamp','timestamp'))"
        try { $t = ([datetime]$t).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { }
        $rows.Add([pscustomobject]@{
            N = $n; Time = $t
            User = "$(Get-AuditField $r @('user','user_id','username','email'))"
            SrcIP = "$(Get-AuditField $r @('src_ip','client_ip'))"
            Method = $method
            Path = "$(Get-AuditField $r @('req_path','path','api','uri'))"
            Result = "$(Get-AuditField $r @('rsp_code','response_code','status'))"
            PrefixCount = $pfx.Count; Added = $added; Removed = $removed
        })
    }
    $rows.ToArray() | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'audit-changes.csv')
    Write-Host ''
    if (-not $rows.Count) {
        Write-Host "No audit entries mention '$ObjectName' in the window (check the name, or the audit-log retention)."
    } else {
        $rows | Where-Object { $_.Method -notmatch '^GET$' } | Format-Table N, Time, User, SrcIP, Method, Result, PrefixCount, Added, Removed -AutoSize -Wrap | Out-String -Width 400 | Write-Host
        Write-Host ("GET (read) entries hidden from the table: {0}" -f @($rows | Where-Object { $_.Method -match '^GET$' }).Count)
    }
    Write-Host 'Files: audit-changes.csv, raw\audit_logs.jsonl, raw\audit_<n>_<method>.json (request bodies)'
}
