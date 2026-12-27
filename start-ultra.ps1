# ARTEX Ultra one-click local launcher (Windows; no Docker required).
#
# Starts local PostgreSQL (if installed as a service), the backend on
# 127.0.0.1:8787 and the Next.js frontend on localhost:5173 with the Red-team
# mode + stealth layer preconfigured out of the box:
#   - stealth noise profile (persisted in Settings; env fallback too)
#   - User-Agent pool + allowlisted browser-like default headers
#   - TLS/JA3 fingerprint profile "chrome" (uTLS on direct transports)
#   - opt-in shared/private Playwright browser stealth baseline
#   - LLM provider from ANTHROPIC_API_KEY (base URL https://opensynapse.top, model Cyber)
#   - ARTEX_SANDBOX=off + degraded isolation banner (Windows development host)
#
# Usage (PowerShell, Administrator recommended for the PostgreSQL service):
#   .\start-ultra.ps1
#
# The local demo DB password defaults to the one created on this machine
# (artex_local_dev); override with ARTEX_PG_PASSWORD. ANTHROPIC_API_KEY is read
# from the current process/user environment (never written to disk here).
param(
  [string]$PgPassword = $(if ($env:ARTEX_PG_PASSWORD) { $env:ARTEX_PG_PASSWORD } else { "artex_local_dev" })
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$runDir = Join-Path $root ".run"
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$logDir = if (Test-Path "E:\Temp\artex-run") { "E:\Temp\artex-run" } else { $runDir }
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

# 1. Local PostgreSQL service.
$pg = Get-Service -Name "postgresql-x64-16" -ErrorAction SilentlyContinue
if ($pg -and $pg.Status -ne "Running") {
  Write-Host "[start-ultra] starting PostgreSQL service..."
  Start-Service -Name "postgresql-x64-16"
}

# 2. Ultra defaults (non-secret).
$env:ARTEX_PG_HOST = if ($env:ARTEX_PG_HOST) { $env:ARTEX_PG_HOST } else { "127.0.0.1" }
$env:ARTEX_PG_PORT = if ($env:ARTEX_PG_PORT) { $env:ARTEX_PG_PORT } else { "5432" }
$env:ARTEX_PG_USER = if ($env:ARTEX_PG_USER) { $env:ARTEX_PG_USER } else { "artex" }
$env:ARTEX_PG_DBNAME = if ($env:ARTEX_PG_DBNAME) { $env:ARTEX_PG_DBNAME } else { "artex" }
$env:ARTEX_PG_SSLMODE = if ($env:ARTEX_PG_SSLMODE) { $env:ARTEX_PG_SSLMODE } else { "disable" }
$env:ARTEX_PG_PASSWORD = $PgPassword
$env:ARTEX_SANDBOX = if ($env:ARTEX_SANDBOX) { $env:ARTEX_SANDBOX } else { "off" }
$env:ARTEX_ALLOW_UNISOLATED = if ($env:ARTEX_ALLOW_UNISOLATED) { $env:ARTEX_ALLOW_UNISOLATED } else { "1" }
$env:ARTEX_SKILL_DIR = Join-Path $root "skills"
$env:ARTEX_CONFIG = if ($env:ARTEX_CONFIG) { $env:ARTEX_CONFIG } else { Join-Path $logDir "config.json" }
if (-not $env:ARTEX_JWT_KEY_DIR) {
  $existingKeys = Join-Path $logDir "keys"
  if (-not (Test-Path $existingKeys)) { $existingKeys = Join-Path $runDir "keys" }
  $env:ARTEX_JWT_KEY_DIR = $existingKeys
}
$dataDir = if (Test-Path (Join-Path $logDir "data")) { Join-Path $logDir "data" } else { Join-Path $runDir "data" }
$env:ARTEX_DATA_DIR = $dataDir

$env:ARTEX_NOISE_PROFILE = if ($env:ARTEX_NOISE_PROFILE) { $env:ARTEX_NOISE_PROFILE } else { "stealth" }
$env:ARTEX_TLS_PROFILE = if ($env:ARTEX_TLS_PROFILE) { $env:ARTEX_TLS_PROFILE } else { "chrome" }
$env:ARTEX_BROWSER_STEALTH = if ($env:ARTEX_BROWSER_STEALTH) { $env:ARTEX_BROWSER_STEALTH } else { "true" }
$ua1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
$ua2 = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
if (-not $env:ARTEX_TARGET_USER_AGENTS) { $env:ARTEX_TARGET_USER_AGENTS = "$ua1|$ua2" }
if (-not $env:ARTEX_BROWSER_USER_AGENT) { $env:ARTEX_BROWSER_USER_AGENT = $ua1 }
if (-not $env:ARTEX_TARGET_HEADERS) {
  $env:ARTEX_TARGET_HEADERS = "Accept-Language: en-US,en;q=0.9|Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8|Upgrade-Insecure-Requests: 1|Sec-Fetch-Dest: document|Sec-Fetch-Mode: navigate|Sec-Fetch-Site: none|Sec-Fetch-User: ?1"
}

# LLM: inherit ANTHROPIC_API_KEY from the user/machine environment.
if (-not $env:ARTEX_LLM_PROVIDER) { $env:ARTEX_LLM_PROVIDER = "anthropic" }
if (-not $env:ARTEX_LLM_MODEL) { $env:ARTEX_LLM_MODEL = "Cyber" }
if (-not $env:ARTEX_LLM_BASE_URL) { $env:ARTEX_LLM_BASE_URL = "https://opensynapse.top" }
if (-not $env:ARTEX_LLM_PRIVATE_ENDPOINTS) { $env:ARTEX_LLM_PRIVATE_ENDPOINTS = "opensynapse.top:443" }
if (-not $env:ANTHROPIC_API_KEY) {
  Write-Warning "[start-ultra] ANTHROPIC_API_KEY is not set; tasks will stay in planning retry until an LLM profile is configured in the UI."
}

# 3. Build backend.
Write-Host "[start-ultra] building backend..."
& go build -o (Join-Path $runDir "artex.exe") ./cmd/artex
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

# 4. Start backend if 8787 is free.
$listening = Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue
if (-not $listening) {
  Write-Host "[start-ultra] starting backend on 127.0.0.1:8787..."
  Start-Process -FilePath (Join-Path $runDir "artex.exe") `
    -ArgumentList "-addr", "127.0.0.1:8787", "-proxy", "127.0.0.1:8788", "-data", $dataDir `
    -RedirectStandardOutput (Join-Path $logDir "backend.log") `
    -RedirectStandardError (Join-Path $logDir "backend.err.log") `
    -WindowStyle Hidden | Out-Null
} else {
  Write-Host "[start-ultra] backend already listening on 8787"
}

# 5. Start frontend if 5173 is free.
$front = Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue
if (-not $front) {
  if (-not (Test-Path (Join-Path $root "web\node_modules"))) {
    Write-Host "[start-ultra] installing web dependencies (npm ci)..."
    Push-Location (Join-Path $root "web"); npm ci; Pop-Location
  }
  Write-Host "[start-ultra] starting frontend on http://localhost:5173 ..."
  Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev", "--", "-p", "5173" -WorkingDirectory (Join-Path $root "web") `
    -RedirectStandardOutput (Join-Path $logDir "frontend.log") -RedirectStandardError (Join-Path $logDir "frontend.err.log") `
    -WindowStyle Hidden | Out-Null
} else {
  Write-Host "[start-ultra] frontend already listening on 5173"
}

# 6. Wait for health.
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Milliseconds 500
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8787/api/health" -TimeoutSec 2
    if ($r.StatusCode -eq 200) { $ok = $true; break }
  } catch { }
}
if ($ok) {
  Write-Host ""
  Write-Host "[start-ultra] READY  ->  http://localhost:5173"
  Write-Host "[start-ultra] API    ->  http://127.0.0.1:8787"
  Write-Host "[start-ultra] Login  ->  username ARTEX / password ArtexDemo2026! (change in UI)"
  Write-Host "[start-ultra] Stealth defaults: noise=stealth, UA pool, target headers, TLS profile=chrome, browser stealth=true"
  Write-Host "[start-ultra] Logs: $logDir\backend.log / backend.err.log / frontend.log"
} else {
  Write-Warning "[start-ultra] backend did not become healthy; see $logDir\backend.err.log"
  exit 1
}
