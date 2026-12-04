# Changelog

## 0.2.0 - 2026-12-02
- Wazuh 4.14.11 integration: custom rules (Sysmon and Security 4688 variants), REST/indexer client, `/api/wazuh/status` and `/api/wazuh/sync`, "Sync Wazuh" button, alert de-duplication.
- Windows agent enrolled; real 4688 event validated end to end (rule 100111).
- Alert deep links (`/?alert=<id>`), 4688 field normalisation, integration tests (live tests opt-in), demo recorder, screenshots, cover image, demo video.
- Sysmon installation failed on the development machine (Windows error 6801); documented in docs/wazuh-integration.md.

## 0.1.0 - 2026-12-02
- Initial release: Sysmon/Linux auth/JSONL parsers, 11 detection rules (match, threshold, sequence), ATT&CK mapping, triage workflow, FastAPI backend, dashboard, synthetic attack simulations, Wazuh rules.
