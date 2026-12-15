<#
.SYNOPSIS
  One-time setup for the f5xc-toolkit: creates missing folders and
  stores the F5 XC API token encrypted with DPAPI (outside the project folder and any synced folder).

.DESCRIPTION
  Idempotent. Never overwrites config.json. Only replaces the stored token when
  -ReplaceToken is passed. The token is typed at a hidden prompt - never pass it
  as a parameter and never paste it into chat.

  Must run in Windows PowerShell 5.1 (or pwsh on Windows). DPAPI is Windows-only,
  so do NOT run this from WSL.

.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Bootstrap-F5Audit.ps1
.EXAMPLE
  powershell.exe -ExecutionPolicy Bypass -File .\scripts\Bootstrap-F5Audit.ps1 -ReplaceToken
#>
[CmdletBinding()]
param(
    [string]$Root,
    [switch]$ReplaceToken
)

$ErrorActionPreference = 'Stop'

# PS 5.1: $PSScriptRoot is not reliable inside param() defaults, so resolve it here
if (-not $Root) {
    $here = $PSScriptRoot
    if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
    $Root = Split-Path $here -Parent
}

if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    throw 'Run this from Windows PowerShell, not WSL/Linux - DPAPI encryption is Windows-only.'
}

# ---- Folders ----
foreach ($d in @('scripts', 'data')) {
    $p = Join-Path $Root $d
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p | Out-Null; Write-Host "Created $p" }
    else { Write-Host "Exists  $p" }
}

# ---- Config ----
$cfgPath = Join-Path $Root 'config.json'
if (-not (Test-Path $cfgPath)) { throw "config.json missing in $Root - copy config.example.json to config.json and edit it first." }
$cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
Write-Host "Config  $cfgPath (tenant: $($cfg.tenantShortName), namespace: $($cfg.defaultNamespace))"

# ---- Token (DPAPI, outside the project folder) ----
$credFile = [Environment]::ExpandEnvironmentVariables($cfg.credentialsPath)
$credDir  = Split-Path $credFile -Parent
if (-not (Test-Path $credDir)) { New-Item -ItemType Directory -Path $credDir | Out-Null; Write-Host "Created $credDir" }

if ((Test-Path $credFile) -and -not $ReplaceToken) {
    Write-Host "Token already stored at $credFile (use -ReplaceToken to overwrite)"
    return
}

$sec  = Read-Host 'Paste F5 XC API token (input hidden)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try     { $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

# Tolerate a pasted "APIToken " prefix or surrounding whitespace
$plain = ($plain.Trim()) -replace '^APIToken\s+', ''
if ($plain.Length -lt 20) {
    Remove-Variable plain
    throw 'Token looks too short - nothing was saved.'
}

$clean = ConvertTo-SecureString $plain -AsPlainText -Force
Remove-Variable plain
$clean | Export-Clixml -Path $credFile -Force
Write-Host "Token stored (DPAPI-encrypted, this user + this machine only) at $credFile"
