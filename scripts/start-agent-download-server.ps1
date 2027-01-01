[CmdletBinding()]
param(
    [int]$Port = 8090,
    [int]$IngestPort = 8081,
    [switch]$OpenFirewall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $RepoRoot "dist\agent"

if (-not (Test-Path -LiteralPath (Join-Path $DistDir "sime-agent-linux.tar.gz"))) {
    Write-Host "Building SIME Agent installers..." -ForegroundColor Cyan
    & python (Join-Path $RepoRoot "scripts\build-agent-dist.py")
    if ($LASTEXITCODE -ne 0) { throw "Failed to build agent packages." }
}

if ($OpenFirewall) {
    $ruleName = "SIME-Agent-Download-$Port"
    if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Private | Out-Null
        Write-Host "Opened firewall port $Port (Private profile)." -ForegroundColor Green
    }
}

& python (Join-Path $RepoRoot "scripts\serve-agent-download.py") --port $Port --ingest-port $IngestPort --dir $DistDir
