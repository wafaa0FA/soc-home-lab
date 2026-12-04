# Test results - SOC Home Lab 0.2.0 (development build)

Environment: Windows 11 (10.0.26300), Python 3.13.17, pytest 9.2.0, FastAPI 0.165.0, Wazuh 4.14.11 (Docker Desktop 29.10.1), Microsoft Edge (headless) for screenshots, Playwright for the demo recording. Date: 2026-12-02.

| Check | Command | Result |
|---|---|---|
| Offline suite | `python -m pytest -q` | 40 passed, 2 skipped (live tests) |
| Live suite | `WAZUH_LIVE=1 python -m pytest -q` | 42 passed |
| Dependency audit | `python -m pip_audit -r requirements.txt` | No known vulnerabilities found |
| Secret scan (history) | `gitleaks git .` (v8.30.1) | no leaks (1 commit scanned; run again before publishing) |
| Secret scan (tree) | `gitleaks dir .` | no leaks |
| Wazuh rule syntax | `wazuh-analysisd -t` in manager container | no errors |
| Real event trace | encoded PowerShell on lab endpoint | Security 4688 at 22:14:13 -> rule 100111 (level 10, T1059.001) -> imported as `WZ-100111` |
| Agent status | Wazuh API `/agents` | `lab-agent-01` active |

Defects found and fixed during integration testing:
1. Custom rules existed only for Sysmon field names, so a real 4688 event matched only stock rule 67027 - 4688 rule variants added.
2. `soc_lab.wazuh` read Sysmon field names (`image`), leaving process fields empty for 4688 events - normalised in `soc_lab/app.py`.
3. Smooth scrolling blocked headless screenshots of deep-linked alerts - changed to non-animated scroll.

Not executed / not passing:
- **Sysmon installation failed** (Windows error 6801 on `wevtutil im`, reproduced with a dummy manifest). No real Sysmon events exist.
- Other custom Wazuh rules (100101/2/5/7, 100112/5/7, 100103) were not triggered by real events.
- Docker image of the lab app not built; no clean-machine install test; no browser assertion tests.
