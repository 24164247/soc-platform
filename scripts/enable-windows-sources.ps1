param(
    [switch]$SkipAuditPolicy
)

$ErrorActionPreference = "Stop"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

Write-Host "Enabling Windows audit policy for the channels the SOC agent reads..." -ForegroundColor Cyan
if (-not $SkipAuditPolicy) {
    $subcategories = @(
        "Logon",
        "Logoff",
        "Account Lockout",
        "Other Logon/Logoff Events",
        "Special Logon",
        "Process Creation",
        "Audit Policy Change",
        "Security Group Management",
        "User Account Management",
        "File Share",
        "Filtering Platform Connection",
        "Filtering Platform Packet Drop"
    )
    foreach ($name in $subcategories) {
        try {
            & auditpol /set /subcategory:"$name" /success:enable /failure:enable | Out-Null
            Write-Host "  auditpol: $name"
        } catch {
            Write-Warning "auditpol failed for ${name}: $($_.Exception.Message)"
        }
    }
}

Write-Host "Enabling Windows Firewall dropped/allowed connection logging..." -ForegroundColor Cyan
try {
    & netsh advfirewall set allprofiles logging droppedconnections enable | Out-Null
    & netsh advfirewall set allprofiles logging allowedconnections enable | Out-Null
    & netsh advfirewall set allprofiles logging maxfilesize 32767 | Out-Null
} catch {
    Write-Warning "Could not enable firewall text logging: $($_.Exception.Message)"
}

$firewallLog = Join-Path $env:SystemRoot "System32\LogFiles\Firewall\pfirewall.log"
Write-Host "Firewall text log: $firewallLog"
Write-Host "DNS server debug log (if DNS role): $env:SystemRoot\System32\dns\dns.log"
Write-Host "DHCP server audit logs (if DHCP role): $env:SystemRoot\System32\dhcp\DhcpSrvLog-*.log"

Write-Host ""
Write-Host "Now restart the SIME agent so it reloads its channel list:" -ForegroundColor Yellow
Write-Host "  scripts\start-sime-agent.ps1 -Restart" -ForegroundColor Yellow
Write-Host ""
Write-Host "DNS/DHCP/VPN event channels only exist when the corresponding Windows role is installed."
Write-Host "If the role is not installed there is nothing to collect on this host."
