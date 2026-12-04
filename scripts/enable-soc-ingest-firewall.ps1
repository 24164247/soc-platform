[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$LocalAddresses = @("192.168.20.1", "192.168.200.122"),
    [string[]]$RemoteNetworks = @("192.168.20.0/24", "192.168.200.0/23")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

$rules = @(
    @{ Name = "SOC-Syslog-UDP-514"; DisplayName = "SOC log ingestion - Syslog UDP 514"; Protocol = "UDP"; Port = 514 },
    @{ Name = "SOC-Syslog-TCP-601"; DisplayName = "SOC log ingestion - Syslog TCP 601"; Protocol = "TCP"; Port = 601 },
    @{ Name = "SOC-Wazuh-TCP-1514"; DisplayName = "SOC log ingestion - Wazuh TCP 1514"; Protocol = "TCP"; Port = 1514 },
    @{ Name = "SOC-Wazuh-Enroll-TCP-1515"; DisplayName = "SOC agent enrollment - Wazuh TCP 1515"; Protocol = "TCP"; Port = 1515 }
)

foreach ($rule in $rules) {
    if ($PSCmdlet.ShouldProcess("$($rule.Protocol) $($rule.Port)", "Allow from $($RemoteNetworks -join ', ') to $($LocalAddresses -join ', ')")) {
        Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule

        New-NetFirewallRule `
            -Name $rule.Name `
            -DisplayName $rule.DisplayName `
            -Direction Inbound `
            -Action Allow `
            -Enabled True `
            -Profile Any `
            -Protocol $rule.Protocol `
            -LocalPort $rule.Port `
            -LocalAddress $LocalAddresses `
            -RemoteAddress $RemoteNetworks |
            Out-Null
    }
}

Write-Output "SOC ingest firewall rules are limited to the specified local addresses and remote networks."
