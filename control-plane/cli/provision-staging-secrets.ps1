<#
.SYNOPSIS
  Zero-leak Cloudflare staging secrets provisioner for Integrity Platform 2.0.
  Authenticates Wrangler if needed, generates fresh Ed25519 WITNESS_KEYRING_JSON and
  TENANT_BOOTSTRAP_SECRET in memory, pipes them directly via stdin to `wrangler secret put`
  (NEVER prints secrets to stdout, disk, or clipboard), deploys staging, and verifies JWKS.
#>
[CmdletBinding()]
param(
    [string]$EnvName = "staging"
)

$ErrorActionPreference = "Stop"
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
$cpDir = "D:\SubnetOPS3.0\side-projects\integrity-platform\control-plane"
Set-Location $cpDir

if (-not (Get-Command wrangler -ErrorAction SilentlyContinue)) {
    Write-Error "wrangler is not on PATH. Run: npm.cmd install -g wrangler"
    exit 1
}

Write-Host "=== 1. Checking Wrangler auth ===" -ForegroundColor Cyan
$who = wrangler whoami 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or $who -match "not authenticated") {
    Write-Host "Running wrangler login (click Allow in the browser tab)..." -ForegroundColor Yellow
    wrangler login
    if ($LASTEXITCODE -ne 0) { throw "wrangler login failed" }
}

Write-Host "=== 2. Deploying Worker (--env $EnvName) ===" -ForegroundColor Cyan
wrangler deploy --env $EnvName
if ($LASTEXITCODE -ne 0) { throw "wrangler deploy failed" }

Write-Host "=== 3. Generating & piping WITNESS_KEYRING_JSON (stdin, zero stdout) ===" -ForegroundColor Cyan
$kid = "witness-$EnvName-" + (Get-Date -Format "yyyy-MM-dd")
$jsKeygen = @"
import { generateEd25519KeyEntry } from './src/crypto.mjs';
const k = await generateEd25519KeyEntry('$kid');
process.stdout.write(JSON.stringify([{ ...k.privateJwk, status: 'active', createdAt: k.createdAt }]));
"@
$jsKeygen | node --input-type=module | wrangler secret put WITNESS_KEYRING_JSON --env $EnvName
if ($LASTEXITCODE -ne 0) { throw "wrangler secret put WITNESS_KEYRING_JSON failed" }

Write-Host "=== 4. Generating & piping TENANT_BOOTSTRAP_SECRET (stdin, zero stdout) ===" -ForegroundColor Cyan
$jsBoot = "import crypto from 'node:crypto'; process.stdout.write('boot_' + crypto.randomBytes(24).toString('hex'));"
$jsBoot | node --input-type=module | wrangler secret put TENANT_BOOTSTRAP_SECRET --env $EnvName
if ($LASTEXITCODE -ne 0) { throw "wrangler secret put TENANT_BOOTSTRAP_SECRET failed" }

Write-Host "=== 5. Live health & JWKS verification ===" -ForegroundColor Green
$base = "https://integrity-control-plane-v2-staging.dirl2030.workers.dev"
curl.exe -sS "$base/api/v2/health"
Write-Host ""
curl.exe -sS "$base/.well-known/jwks.json"
Write-Host "`nDONE! Both secrets uploaded directly via stdin (never printed or saved)." -ForegroundColor Green
