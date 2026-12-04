# Wazuh and Windows endpoint integration

This document records exactly what was done and verified on the development machine (Windows 11 build 10.0.26300, Docker Desktop 29.10 / Compose v5.8, Wazuh 4.14.11), including what did **not** work.

## 1. Deploy Wazuh (official single-node Docker deployment)

```powershell
git clone --depth 1 -b v4.14.11 https://github.com/wazuh/wazuh-docker.git
cd wazuh-docker\single-node
docker compose -f generate-indexer-certs.yml run --rm generator
wsl -d docker-desktop sysctl -w vm.max_map_count=262144
```

Bind every published port to loopback (edit `docker-compose.yml`, e.g. `"127.0.0.1:55000:55000"`, dashboard `"127.0.0.1:8443:5601"`), then add a compose override that mounts this repository's rules:

```yaml
# docker-compose.override.yml
services:
  wazuh.manager:
    volumes:
      - <path-to-repo>/wazuh/local_rules.xml:/var/ossec/etc/rules/local_rules.xml:ro
```

```powershell
docker compose up -d
```

The official compose file ships **default credentials**. They are acceptable only because every port is bound to loopback; change them before any wider use. The lab app reads credentials from environment variables (`.env.example`) and the repository contains none.

Verified: indexer cluster `green`, manager API reports version 4.14.11, manager services (`analysisd`, `remoted`, `authd`, `apid`, `db`, ...) running.

## 2. Rules

`wazuh/local_rules.xml` defines custom rules 100101-100117:

| Wazuh id | Lab rule | Source event | ATT&CK |
|---|---|---|---|
| 100101 / 100111 | SOC-001 encoded PowerShell | Sysmon 1 / Security 4688 | T1059.001 |
| 100102 / 100112 | SOC-002 LSASS dump tooling | Sysmon 1 / Security 4688 | T1003.001 |
| 100105 / 100115 | SOC-005 schtasks /create | Sysmon 1 / Security 4688 | T1053.005 |
| 100107 / 100117 | SOC-007 wevtutil clear log | Sysmon 1 / Security 4688 | T1070.001 |
| 100103 | SOC-003 SSH brute force (frequency) | sshd syslog | T1110 |

The file passes `wazuh-analysisd -t`. **Only rule 100111 has been exercised end to end** (section 4). The Sysmon variants (1001x1 with `win.eventdata.image`) and the other 4688 variants were not triggered by real events.

## 3. Windows endpoint

### Sysmon status: NOT working on the development machine
`Sysmon64.exe -i` fails with `wevtutil.exe returned failure / Event manifest installation failed`. Investigation (transcripts were kept locally, not in this repository):

* Manually running `wevtutil im` on the manifest embedded in Sysmon returns Win32 error **6801** (`ERROR_RM_NOT_ACTIVE`, "Transaction support within the specified resource manager is not started or was shut down due to an error").
* A harmless dummy provider manifest fails with the identical error, so the fault is in Windows (this build) rather than in Sysmon.
* `DISM /RestoreHealth` and `sfc /scannow` completed cleanly, a restart and `fsutil resource setautoreset` did not help, `chkdsk` reported no problems, and the registry transaction log files looked healthy.

Therefore no real Sysmon events were collected and the Sysmon-based Wazuh rules and the parser's Sysmon path have only been tested with **synthetic** XML. `scripts/windows/setup-lab-endpoint.ps1` is the (unvalidated-on-this-machine) installation script for a machine where Sysmon installs correctly.

### Native process auditing instead (validated)
Windows Security event 4688 with command lines provides similar process telemetry:

```powershell
# elevated; records the previous state first
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit -Name ProcessCreationIncludeCmdLine_Enabled -PropertyType DWord -Value 1 -Force
# revert
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:disable
Remove-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit -Name ProcessCreationIncludeCmdLine_Enabled
```

### Wazuh agent
```powershell
msiexec /i wazuh-agent-4.14.11-1.msi /qn WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=lab-agent-01
```
Verify the MSI SHA-256 first. The default agent configuration collects the Security channel. Result: agent `001 lab-agent-01`, status `active`.

**Privacy note:** the agent forwards *every* process creation and command line on that PC to the local Wazuh indexer. Use a dedicated lab machine/VM, or remove the agent when finished.

## 4. End-to-end validation (real event)

1. Harmless action on the endpoint: `powershell.exe -NoProfile -EncodedCommand <base64 of "Write-Output '...'">`.
2. Windows logs Security event **4688** with the command line.
3. The agent forwards it; the manager matches stock rule 67027 and then custom **rule 100111** (level 10, T1059.001).
4. The alert is stored in `wazuh-alerts-*`; `POST /api/wazuh/sync` imports it as alert `WZ-100111` in the dashboard; it can be investigated and triaged like any other alert.

A first attempt only matched the stock rule 67027 because the custom rules then existed only for Sysmon field names; the 4688 rule variants were added to fix that.

## 5. Importing into the lab dashboard

```powershell
$env:WAZUH_API_USER="..."; $env:WAZUH_API_PASSWORD="..."; $env:WAZUH_INDEXER_USER="..."; $env:WAZUH_INDEXER_PASSWORD="..."
$env:WAZUH_INSECURE_TLS="1"      # loopback lab certificates only; prefer WAZUH_CA_CERT
python -m soc_lab
# dashboard -> "Sync Wazuh"   (or POST /api/wazuh/sync?scope=custom|all)
```

`scope=custom` imports only alerts from the lab's rules (ids starting `1001`); `scope=all` imports the newest alerts of any rule.

## 6. Known issues
* The manager logs `Could not read XML string` for some 4688 events whose command line contains quote characters; the affected events were not investigated further.
* Wazuh stores backslashes doubled in event data; the app normalises them on import.
* `soc_lab/wazuh.py` maps Sysmon field names; native 4688 field names are normalised in `soc_lab/app.py` (`_enrich_4688`).
