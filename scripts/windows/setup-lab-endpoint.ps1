<#
  Sets up an AUTHORIZED Windows lab endpoint: Sysmon + Wazuh agent forwarding to a LOCAL manager.
  Run from an elevated PowerShell. Modifies the machine it runs on (installs a driver service and an agent),
  so only run it on a machine you own and are willing to use as a lab endpoint.

  Usage:  .\setup-lab-endpoint.ps1 -AgentMsi <path> -AgentMsiSha256 <hash> -SysmonConfig <path> [-Manager 127.0.0.1]
#>
param(
  [Parameter(Mandatory)][string]$AgentMsi,
  [Parameter(Mandatory)][string]$AgentMsiSha256,
  [Parameter(Mandatory)][string]$SysmonConfig,
  [string]$Manager = "127.0.0.1",
  [string]$AgentName = "lab-agent-01"
)
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run as Administrator" }

if ((Get-FileHash $AgentMsi -Algorithm SHA256).Hash -ne $AgentMsiSha256.ToUpper()) { throw "Agent MSI hash mismatch" }

# 1. Sysmon (Microsoft Sysinternals, via winget)
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  winget install --id Microsoft.Sysinternals.Sysmon --source winget --accept-package-agreements --accept-source-agreements
  $pkg = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory -Filter "Microsoft.Sysinternals.Sysmon*" | Select-Object -First 1
  $sysmon = if ($pkg) { Join-Path $pkg.FullName "Sysmon64.exe" } else { $null }
  if (-not $sysmon -or -not (Test-Path $sysmon)) { throw "Sysmon64.exe not found after install" }
  & $sysmon -accepteula -i $SysmonConfig
  if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed (exit $LASTEXITCODE)" }
} else { Write-Host "Sysmon already installed; updating config"; sysmon64 -c $SysmonConfig }

# 2. Wazuh agent
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
  Start-Process msiexec.exe -Wait -ArgumentList "/i `"$AgentMsi`" /qn WAZUH_MANAGER=$Manager WAZUH_AGENT_NAME=$AgentName"
}

# 3. Collect the Sysmon channel
$conf = "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"
$xml = Get-Content $conf -Raw
if ($xml -notmatch "Microsoft-Windows-Sysmon/Operational") {
  $block = "  <localfile>`n    <location>Microsoft-Windows-Sysmon/Operational</location>`n    <log_format>eventchannel</log_format>`n  </localfile>`n`n</ossec_config>"
  $idx = $xml.LastIndexOf("</ossec_config>")
  $xml = $xml.Substring(0, $idx) + $block + $xml.Substring($idx + "</ossec_config>".Length)
  Set-Content $conf $xml -Encoding UTF8
}
Restart-Service WazuhSvc
Get-Service Sysmon64, WazuhSvc | Format-Table Name, Status
