# f5xc-toolkit

PowerShell scripts for auditing and safely changing an **F5 Distributed Cloud (F5 XC / Volterra)** tenant through its public REST API:
HTTP load balancers, origin pools, health checks, WAF (app firewall) policies and exclusions, service policies, IP prefix sets,
rate limits, Data Guard and more.

Two kinds of scripts:

* **Read-only audit scopes** (`Invoke-F5Audit.ps1 -Scope ...`) - inventory, origin mapping, WAF mode, access logs, security events,
  allow-list comparison, TLS/cert chain, audit logs. Only HTTP GET, plus POST for log/event queries.
* **Change scripts** (`scripts\Set-*.ps1`, `scripts\New-OriginService.ps1`) - each changes ONE kind of object and follows the same
  safety pattern (see below). They are dry-run by default.

Everything runs on **Windows PowerShell 5.1** (also works in PowerShell 7 on Windows). All files are plain ASCII.
The API token is stored DPAPI-encrypted, so the scripts must run on Windows as the same user that stored the token (not WSL/Linux).

> Use at your own risk. These scripts can change production load balancers and WAF policies. Always read the dry-run output,
> test on a non-production object first, and keep the generated backups.

## Quick start

1. Clone the repo and open Windows PowerShell in the folder.
2. Create your config: copy `config.example.json` to `config.json` and edit it (tenant name, console URL, namespace).
   `config.json` is git-ignored.
3. Create an API token in the F5 XC console (Administration -> Personal Management -> Credentials -> Add Credentials -> API Token)
   and store it. The token is typed at a hidden prompt - never pass it as a parameter and never paste it into chat or tickets:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\Bootstrap-F5Audit.ps1 -ReplaceToken
```

4. Test the connection:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope Connect -RunName conn-test
```

Expected: `OK - token works. origin_pools: N, http_loadbalancers: N`. HTTP 401 later means the token expired - run Bootstrap again.

Every run writes to its own folder `data\<RunName>_<yyyyMMdd-HHmmss>\` (raw JSON, CSV files, run.log). `data\` is git-ignored.

## Read-only scopes

`Invoke-F5Audit.ps1 -Scope <X> -RunName <name> [options]`

| Scope | What it does | Key parameters |
|---|---|---|
| Connect | token / connectivity check | - |
| Inventory | snapshot of every LB, WAF policy, service policy and IP prefix set (WAF mode, exclusions, chain, rate limit, HSTS, redirect, TLS level ...) | - |
| OriginPools | LB -> origin pool -> origin IP mapping, finds origins shared by several LBs | config keys `criticalLBs`, `focusOrigins` (optional) |
| WafPolicies | WAF enforcement mode per policy and per LB | - |
| AccessLogs | access logs of one LB, summarized by status / origin / client | `-LoadBalancer`, `-Hours` (max 720) or `-Since yyyy-MM-dd`, `-SrcIp a,b` or `-SrcIpFile file.txt` |
| SecurityEvents | WAF / bot / service-policy events vs. traffic, which hits are covered by exclusions, proposed exclusions | `-LoadBalancer`, `-Hours`, `-RefLoadBalancer`, `-HomeCountry` |
| AllowList | compares the source IPs allowed on an LB with a desired CSV list | `-LoadBalancer`, `-AllowListCsv` |
| OriginTls | LB certificate chain, origin pool TLS settings, trusted CA list | `-LoadBalancer` |
| AuditLogs | who changed an object, when, and which prefixes were added/removed | `-ObjectName`, `-Since` or `-Hours` |

Examples:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope Inventory -RunName inventory
```

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope AccessLogs -RunName app1-24h -LoadBalancer app1-external-lb -Hours 24
```

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Invoke-F5Audit.ps1 -Scope SecurityEvents -RunName app1-waf -LoadBalancer app1-external-lb -Hours 168 -HomeCountry US
```

Notes:

* Log and event retention is limited (about 8 days on the tenant this was built on; older ranges return HTTP 400). Logs are queried in
  24-hour slices. Very large windows (100k+ records) are slow in PowerShell 5.1 - use `-SrcIp` or a shorter `-Hours`.
* `SecurityEvents` writes `proposed-exclusions.csv`. Treat it as a starting point only: scanners, `.git` / `.env` probes and
  injection attempts will show up there too and must NOT become exclusions.

## Change scripts

| Script | Changes only | Plan file (see `examples\`) |
|---|---|---|
| `scripts\Set-WafExclusions.ps1` | inline WAF exclusion rules of one LB (`-ReplaceExisting` replaces by name; final order = file order) | `waf-exclusions.example.json` |
| `scripts\Set-LbWafPolicy.ps1` | the `app_firewall` of one LB (creates the policy if missing) - e.g. move an LB from monitoring to blocking | `waf-policy-plan.example.json` |
| `scripts\Set-LbServicePolicies.ps1` | service-policy chain of one LB; can create one IP prefix set + one allow-list policy; chain-only plans | `service-policy-plan.example.json`, `service-policy-chain-only.example.json` |
| `scripts\Set-LbCountryPolicy.ps1` | creates one country allow-list policy and sets the chain of one LB | `country-policy-plan.example.json` |
| `scripts\Set-LbRateLimit.ps1` | per-client rate limit of one LB | `rate-limit-plan.example.json` |
| `scripts\Set-LbDataGuard.ps1` | removes one Data Guard rule from one or more LBs | `data-guard-plan.example.json` |
| `scripts\Set-IpPrefixSet.ps1` | adds/removes prefixes in one IP prefix set (descriptions of existing entries kept) | `ipset-plan.example.json` |
| `scripts\Set-OriginPool.ps1` | removes one origin IP from one or more origin pools | `remove-origin-ip-plan.example.json` |
| `scripts\New-OriginService.ps1` | creates a NEW service by cloning a reference one: prefix set, service policy, health check, public + private origin pool, external (+ internal) LB | `new-service-plan.example.json` |
| `scripts\Test-TlsEndpoint.ps1` | client-side check only (no F5 API): DNS, TLS 1.2/1.3, served certificate and chain, with `-ConnectTo <ip>` / `-NoSni` | - |

The example plan files use documentation-only names and addresses (`example.com`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`app1-external-lb`, ...). Copy one to your own `input\` folder (git-ignored), edit it, and point the script at it.

### The safety pattern (all change scripts)

1. **Dry-run by default.** Without `-Apply` the script only reads, saves a backup, and prints exactly what it would change.
2. **Backup first.** `data\<run>\backup-before.json` holds the full object as it was.
3. **`-Apply` asks you to type the object name** (LB, pool, set ...) before anything is sent.
4. **`resource_version` check.** If the object changed between backup and apply, the script aborts.
5. **Narrow changes.** Only the targeted field is replaced; the script compares the new body with the backup and stops if anything
   else would differ. Shared objects (for example a shared WAF exclusion policy) are never modified from a per-LB script.
6. **Verify after the change**, and print the rollback command.
7. **Rollback:** `<script> -LoadBalancer <lb> -RestoreFrom .\data\<run>\backup-before.json -Apply`
   (`New-OriginService.ps1` uses `-RollbackFrom <created.json>`).

Typical use:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RulesFile .\input\my-exclusions.json
```

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\Set-WafExclusions.ps1 -LoadBalancer app1-external-lb -RulesFile .\input\my-exclusions.json -Apply
```

## Plan file formats

* **WAF exclusions** - a JSON array of rules. Each rule: `metadata{name,description,disable}`, a domain (`any_domain: {}` or `exact_value`),
  `path_regex` or `path_prefix`, `methods`, and `app_firewall_detection_control` with `exclude_signature_contexts`,
  `exclude_violation_contexts`, `exclude_attack_type_contexts`, `exclude_bot_name_contexts`.
* **WAF policy** - `loadBalancer` plus the `appFirewall` object (`name`, `description`, `spec`).
* **Service policy** - `loadBalancer`, optional `ipPrefixSet` + `servicePolicy` to create, and the final `chain`.
  Chain-only plan: `expectCurrentChain`, `keepAllExisting`, `chain`.
* **Country policy** - `loadBalancer`, `expectCurrentChain`, `countryPolicy{name,description,countries[]}`, `chain`.
* **Rate limit** - `loadBalancer` plus the F5 `rateLimit` object.
* **Data Guard** - `removeRuleName`, `loadBalancers[]`.
* **IP prefix set** - `ipPrefixSet`, `add[]` (`prefix`, `description`), `remove[]`.
* **Origin pool** - `removeIp`, `originPools[]`.
* **New service** - `service`, `domain`, `origin{ip,port}`, `healthCheck{name,path,expectedStatusCodes}`, `ipPrefixSet`, `servicePolicy`,
  `externalChainBefore`, `wafPolicy`, `createInternal`, `internalVip`, and `references` (the existing pools / LBs to clone from).
  The DNS record is never touched - nothing sends traffic to the new LB until you change DNS.
* **Desired allow list** (AllowList scope) - CSV with `Prefix,Description,Action,Note`; Action is KEEP / REMOVE / CONFIRM / IGNORE.

## Lessons learned / gotchas

* A WAF block shows in the access log as **200 + `blocked_by_waf`**, a rate limit as **429**, and a country / IP deny as
  **403 + `ext_authz_denied`**. Do not count blocks by 403 alone.
* WAF exclusion rules are **first-match**: put specific rules first and repeat general exclusions in each path rule.
* `exact_value` domains are matched **case-sensitively** against the Host header. If clients send mixed case, use `any_domain`
  or add both spellings.
* Service-policy chains must **end with a policy whose default action is deny**; allow policies added in front must default to
  `next_policy`.
* Clients of an F5 XC regional-edge VIP must **send SNI** (call the hostname, not the IP). `Test-TlsEndpoint.ps1 -NoSni` shows what an
  SNI-less client sees.
* Moving a WAF to blocking: first run `SecurityEvents` over 7+ days (and `-RefLoadBalancer` of a comparable LB), add exclusions only for
  proven false positives, re-check, then use `Set-LbWafPolicy.ps1` to attach a dedicated blocking policy.
* Log timestamps from the API are UTC.
* PowerShell 5.1 specifics: unroll JSON arrays, use `Out-String -Width`, keep the files ASCII (no smart quotes or BOM-dependent characters).

## Layout

```
Invoke-F5Audit.ps1        read-only runner (dot-sources scripts\Scope-*.ps1)
scripts\Bootstrap-F5Audit.ps1
scripts\Scope-*.ps1       one file per audit scope
scripts\Set-*.ps1         change scripts
scripts\New-OriginService.ps1
scripts\Test-TlsEndpoint.ps1
examples\                 generic example plan / input files
config.example.json       copy to config.json (git-ignored)
data\                     run output (git-ignored)
input\                    your own plan files (git-ignored)
```

## License

MIT - see `LICENSE`.
