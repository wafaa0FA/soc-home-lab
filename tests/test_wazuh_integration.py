"""Wazuh integration tests.

* Unit/API tests use a sanitised copy of a REAL alert captured from the lab's Wazuh 4.14.11
  manager (tests/fixtures/wazuh_hit_100111.json) and mocked HTTP.
* The `live` test talks to a running Wazuh deployment and is skipped unless WAZUH_LIVE=1
  (plus the WAZUH_* credentials from the environment).
"""
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from soc_lab import app as app_module
from soc_lab import wazuh as wz
from soc_lab.app import create_app

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "wazuh_hit_100111.json").read_text())


def test_hit_to_event_alert_maps_fields():
    ev, al = wz.hit_to_event_alert(FIXTURE, 7, 100001)
    assert ev.source == "wazuh" and ev.host == "lab-agent-01"
    assert "EncodedCommand" in ev.command_line
    assert al.rule_id == "WZ-100111" and al.severity == "high" and al.level == 10
    assert al.technique_id == "T1059.001" and al.tactic == "Execution"
    assert al.event_ids == [7]


def test_import_enriches_4688_fields():
    """soc_lab.wazuh reads Sysmon field names; the app normalises native 4688 fields."""
    store = app_module.Store()
    assert store.import_wazuh([FIXTURE]) == 1
    ev = store.events[0]
    assert ev.process.lower().endswith("windowspowershell" + chr(92) + "v1.0" + chr(92) + "powershell.exe")
    assert ev.process.startswith("C:" + chr(92) + "Windows")
    assert ev.user == "labuser" and "\\\\" not in ev.command_line


@pytest.mark.parametrize("level,sev", [(3, "low"), (7, "medium"), (10, "high"), (12, "high"), (13, "critical"), (15, "critical")])
def test_level_to_severity(level, sev):
    assert wz._severity(level) == sev


def test_unknown_technique_uses_wazuh_labels():
    hit = json.loads(json.dumps(FIXTURE))
    hit["_source"]["rule"]["mitre"] = {"id": ["T9999"], "technique": ["Made Up"], "tactic": ["Impact"]}
    _, al = wz.hit_to_event_alert(hit, 1, 1)
    assert al.technique == "Made Up" and al.tactic == "Impact"


def test_config_requires_tls_settings():
    cfg = wz.WazuhConfig(api_user="u", api_password="p", indexer_user="u", indexer_password="p")
    with pytest.raises(wz.WazuhError):
        wz._ssl_context(cfg, "https://127.0.0.1:55000")
    cfg.insecure_tls = True
    assert wz._ssl_context(cfg, "https://127.0.0.1:55000") is not None
    with pytest.raises(wz.WazuhError):  # insecure opt-in never applies to non-loopback hosts
        wz._ssl_context(cfg, "https://wazuh.example.com:55000")


def test_config_from_env(monkeypatch):
    for k, v in {"WAZUH_API_USER": "a", "WAZUH_API_PASSWORD": "b", "WAZUH_INDEXER_USER": "c",
                 "WAZUH_INDEXER_PASSWORD": "d"}.items():
        monkeypatch.setenv(k, v)
    assert wz.WazuhConfig.from_env().configured
    monkeypatch.delenv("WAZUH_API_USER")
    assert not wz.WazuhConfig.from_env().configured


@pytest.fixture()
def client(monkeypatch):
    for k in ("WAZUH_API_USER", "WAZUH_API_PASSWORD", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"):
        monkeypatch.setenv(k, "x")
    return TestClient(create_app())


def test_sync_unconfigured_returns_503(monkeypatch):
    for k in ("WAZUH_API_USER", "WAZUH_API_PASSWORD", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    c = TestClient(create_app())
    assert c.post("/api/wazuh/sync").status_code == 503
    assert c.get("/api/wazuh/status").json()["configured"] is False


def test_sync_imports_dedupes_and_preserves_across_ingest(client, monkeypatch):
    monkeypatch.setattr(app_module.wz, "fetch_alerts", lambda cfg, size=200, rule_prefix=None: [FIXTURE])
    r = client.post("/api/wazuh/sync").json()
    assert r["imported"] == 1 and r["total_alerts"] == 1
    assert client.post("/api/wazuh/sync").json()["imported"] == 0  # same _id is not imported twice
    # lab-engine ingest re-runs detection but must keep Wazuh alerts
    client.post("/api/simulate/linux_attack_chain")
    alerts = client.get("/api/alerts").json()
    assert any(a["rule_id"] == "WZ-100111" for a in alerts)
    assert len({a["id"] for a in alerts}) == len(alerts)  # ids are unique across sources


def test_wazuh_alert_investigation_and_triage(client, monkeypatch):
    monkeypatch.setattr(app_module.wz, "fetch_alerts", lambda cfg, size=200, rule_prefix=None: [FIXTURE])
    client.post("/api/wazuh/sync")
    a = client.get("/api/alerts").json()[0]
    d = client.get(f"/api/alerts/{a['id']}").json()
    assert d["playbook"] and d["triggering_events"][0]["source"] == "wazuh"
    r = client.patch(f"/api/alerts/{a['id']}", json={"classification": "benign", "note": "lab test event"})
    assert r.json()["classification"] == "benign"


def test_sync_upstream_failure_is_502(client, monkeypatch):
    def boom(*a, **k):
        raise wz.WazuhError("cannot reach 127.0.0.1:9200")
    monkeypatch.setattr(app_module.wz, "fetch_alerts", boom)
    assert client.post("/api/wazuh/sync").status_code == 502


def test_sync_rejects_bad_scope(client):
    assert client.post("/api/wazuh/sync?scope=weird").status_code == 422


# ---------------- live (real Wazuh) ----------------
live = pytest.mark.skipif(os.environ.get("WAZUH_LIVE") != "1", reason="set WAZUH_LIVE=1 with a running Wazuh deployment")


@live
def test_live_manager_and_indexer():
    cfg = wz.WazuhConfig.from_env()
    assert cfg.configured
    assert wz.manager_info(cfg)["api_version"].startswith("4.")
    hits = wz.fetch_alerts(cfg, size=5, rule_prefix="1001")
    assert isinstance(hits, list)


@live
def test_live_custom_rule_alert_reaches_dashboard_api():
    """Requires the lab-agent-01 agent and at least one previously generated 100111 alert."""
    c = TestClient(create_app())
    r = c.post("/api/wazuh/sync")
    assert r.status_code == 200, r.text
    rules = {a["rule_id"] for a in c.get("/api/alerts").json()}
    assert "WZ-100111" in rules, "no SOC-001 (4688) alert in Wazuh yet; run the encoded-PowerShell lab action first"
