# SOC Home Lab

A Security Operations Center laboratory: normalise Windows and Linux logs, run MITRE ATT&CK-mapped detections, import alerts from a real **Wazuh** deployment, and triage everything in one dashboard. Attack scenarios are **synthetic log generators**: nothing is executed and no network traffic is produced.

> **Honest scope note**
> * Wazuh 4.14.11 was deployed with Docker and a real Windows agent is enrolled. A real process-creation event travelled endpoint -> agent -> manager -> custom rule -> this dashboard (see [Actual test results](#actual-test-results)).
> * **Sysmon could not be installed** on the development PC: Windows rejects event-manifest registration (`wevtutil` error 6801) for *any* manifest on that build. Real endpoint telemetry therefore comes from Windows Security event 4688 (with command lines), not Sysmon. Sysmon parsing and rules are tested with synthetic events only. Details: [docs/wazuh-integration.md](docs/wazuh-integration.md).
> * Only Wazuh rule 100111 has been triggered by a real event; the other custom Wazuh rules are syntax-checked but not exercised.

## Problem statement
SOC analysts turn heterogeneous raw logs into prioritised, explainable alerts. This project demonstrates that pipeline end to end in a form that can be run, inspected and tested locally.

## Objectives
- Normalise multiple log sources into one schema.
- Detect single-event, threshold (brute force) and multi-stage (sequence) behaviour.
- Map every alert to a MITRE ATT&CK tactic/technique.
- Integrate a real SIEM (Wazuh) and show its alerts alongside the lab's own.
- Support analyst triage with playbooks, notes and classification.
- Provide safe, reproducible attack simulations.

## Features
| Area | Detail |
|---|---|
| Ingestion | Sysmon XML (events 1, 3, 11, 12/13, 1102), Linux `auth.log`, JSON lines; DTD/XXE rejected; size limits |
| Detection | 11 rules in [`detections/rules.json`](detections/rules.json): `match`, `threshold`, `sequence` |
| Wazuh | custom rules ([`wazuh/local_rules.xml`](wazuh/local_rules.xml)), REST/indexer client, alert import with de-duplication |
| ATT&CK | technique + tactic per alert, link to attack.mitre.org |
| Triage | status, classification (TP/FP/benign), notes; survives re-detection |
| Investigation | per-alert context: triggering events, related events (same host/user), tactic playbook, deep link `/?alert=<id>` |
| Dashboard | KPIs, severity/tactic charts, severity filter, alert detail, file ingest, simulations, "Sync Wazuh" |

## Architecture
```mermaid
flowchart LR
  subgraph Endpoint["Windows lab endpoint"]
    EV["Security 4688 (+ Sysmon where available)"] --> AG[Wazuh agent]
  end
  AG -->|1514/tcp| MGR
  subgraph Docker["Wazuh 4.14.11 (Docker, loopback only)"]
    MGR[Manager + custom rules] --> IDX[(Indexer: wazuh-alerts-*)]
    IDX --> WD[Wazuh dashboard]
  end
  IDX -->|POST /api/wazuh/sync| API
  A[Sysmon XML] --> P[Parsers]
  B[Linux auth.log] --> P
  C[JSONL] --> P
  S[Synthetic simulations] --> P
  P -->|normalised Event| E[Detection engine + rules.json]
  E --> ST[(In-memory store)]
  API[FastAPI] <--> ST
  API --> UI[Dashboard / triage]
```

## Technology stack
Python 3.13, FastAPI, Uvicorn, pytest, vanilla JS/CSS dashboard (no CDN). Wazuh 4.14.11, Docker Desktop, Windows Security auditing.

## Installation
```powershell
git clone <repo-url> soc-home-lab; cd soc-home-lab
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

## Configuration
The lab runs without any configuration. Wazuh import needs the variables in [`.env.example`](.env.example) (set them in your shell; never commit values). The server binds to `127.0.0.1` by default and has **no authentication**.

## Usage
```powershell
python -m soc_lab            # http://127.0.0.1:8000
```
1. Choose a simulation and press **Run simulation**; open an alert for evidence, playbook and triage.
2. Upload your own log (`auto`, `sysmon`, `auth`, `jsonl`) with **Ingest**.
3. With Wazuh configured, press **Sync Wazuh** to import alerts from the lab's custom rules.

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/simulate/linux_attack_chain
curl.exe "http://127.0.0.1:8000/api/alerts?severity=critical"
curl.exe -X POST "http://127.0.0.1:8000/api/wazuh/sync?scope=custom"
```
Interactive API docs: `/docs`.

### Docker deployment
* Lab app: [`docker/`](docker/) (Dockerfile + compose; **not built or run** during development).
* Wazuh: official `wazuh-docker` single-node stack, steps and the exact changes made are in [docs/wazuh-integration.md](docs/wazuh-integration.md).

### Wazuh and endpoint integration
See [docs/wazuh-integration.md](docs/wazuh-integration.md): deployment, rules, native 4688 auditing, agent enrolment, the failed Sysmon install and its diagnosis, and the end-to-end validation.

## Screenshots
Captured from the running application. Alerts dated 2026-01-15 come from the synthetic simulations; the alert dated 2026-12-02 is a real event from the lab endpoint (a harmless encoded PowerShell command). The Wazuh-imported alert shows the local Windows account name; review before publishing.

| | |
|---|---|
| ![Dashboard](screenshots/dashboard.png) | ![Alert detail](screenshots/alert-detail.png) |
| ![Investigation](screenshots/incident-investigation.png) | ![Wazuh alert](screenshots/wazuh-alert-in-lab.png) |

**Not yet captured:** a screenshot of the Wazuh dashboard itself (it requires a login).

## Testing
```powershell
python -m pytest -q                                   # offline: unit + API + mocked Wazuh
$env:WAZUH_LIVE="1"; python -m pytest -q              # also runs live tests against a running Wazuh
python -m pip_audit -r requirements.txt
gitleaks git . ; gitleaks dir .
```

## Actual test results
Executed 2026-12-02 (Windows 11, Python 3.13):
- `pytest` offline: **40 passed, 2 skipped** (the 2 skipped are the live Wazuh tests).
- `WAZUH_LIVE=1 pytest`: **42 passed** against the running Wazuh 4.14.11 deployment (manager API reachable; indexer query; real 100111 alert imported through the API).
- `pip-audit -r requirements.txt`: no known vulnerabilities.
- `gitleaks` 8.30.1: no leaks in git history (1 commit) or in the working tree.
- Verified-event trace (synthetic host): Security 4688 -> agent `lab-agent-01` (active) -> manager -> rule **100111** (level 10, T1059.001) -> imported as `WZ-100111`.
- Not done: Sysmon on a real endpoint (blocked, see above), Docker image build of the lab app, clean-machine install, firing the other custom Wazuh rules with real events, automated browser tests (the demo video is a scripted real browser run, not an assertion suite).
Details: [reports/test-results.md](reports/test-results.md).

## Security considerations
- Loopback bind by default; no authentication or RBAC (lab use only).
- Wazuh credentials come from environment variables only. TLS verification uses a supplied CA; the insecure option is refused for non-loopback hosts.
- The Wazuh agent forwards all process creations with command lines from its host to the local indexer. Use a dedicated lab machine.
- Windows process auditing was enabled on the development PC (revert commands in [docs/wazuh-integration.md](docs/wazuh-integration.md)).
- DOM rendering uses `textContent` only; request bodies are validated; XML DTD/entities are rejected; rule regexes are validated at load.
- Simulations only generate text; RFC 5737 documentation IPs and fictional hosts.

## Known limitations
- No real Sysmon telemetry (Windows build issue); Sysmon-specific Wazuh rules untested against real events.
- Only rule 100111 verified with a real event; the 4688 variants of 100112/100115/100117 and the Linux brute-force rule have not been triggered in Wazuh.
- In-memory storage (resets on restart); no auth; Docker image for the lab app untested.
- `auth.log` has no year (current year assumed). Manager logs an XML-parse warning for some 4688 events with quotes in the command line (not investigated).
- Windows event 4688 is a weaker source than Sysmon (no hashes, no network events).

## Future improvements
Real Sysmon telemetry (VM or fixed Windows build), Sigma rule import, persistent storage, authentication, firing and testing all custom rules via an agent on a disposable VM, alert de-duplication across sources.

## Repository layout
`soc_lab/` source · `detections/` rules · `wazuh/` Wazuh rules · `scripts/` endpoint setup · `docker/` · `tests/` · `docs/` · `reports/` · `screenshots/`
