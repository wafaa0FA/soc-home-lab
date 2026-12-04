import json

import pytest
from fastapi.testclient import TestClient

from soc_lab import simulate
from soc_lab.app import create_app
from soc_lab.engine import RuleError, load_rules, run_detection
from soc_lab.parsers import ParseError, parse_auth_log, parse_auto, parse_jsonl, parse_sysmon_xml

RULES = load_rules()


def detect(text, fmt):
    return run_detection(parse_auto(text, fmt), RULES)


# ---------- parsers ----------
def test_sysmon_parse_fields():
    evs = parse_sysmon_xml(simulate.windows_attack_chain())
    assert len(evs) == 5
    assert evs[0].action == "process_create" and evs[0].host == "WS-LAB-01"
    assert "powershell" in evs[0].process.lower()


def test_sysmon_rejects_dtd_and_bad_xml():
    with pytest.raises(ParseError):
        parse_sysmon_xml('<!DOCTYPE x [<!ENTITY a "b">]><Events/>')
    with pytest.raises(ParseError):
        parse_sysmon_xml("<Events><Event>")


def test_auth_parse_actions():
    evs = parse_auth_log(simulate.linux_attack_chain().splitlines())
    actions = [e.action for e in evs]
    assert actions.count("ssh_failed_login") == 8
    assert "ssh_login" in actions and "sudo_command" in actions and "user_created" in actions
    assert evs[0].src_ip == simulate.ATTACKER_IP


def test_auth_ignores_garbage():
    assert parse_auth_log(["not a log line", "", "Foo 99 99:99:99 h x: y"]) == []


def test_jsonl_valid_and_invalid():
    evs = parse_jsonl(['{"host":"h1","action":"ssh_login","user":"u"}'])
    assert evs[0].host == "h1"
    with pytest.raises(ParseError):
        parse_jsonl(["{bad"])
    with pytest.raises(ParseError):
        parse_jsonl(["[1,2]"])


def test_parse_auto_unknown_format():
    with pytest.raises(ParseError):
        parse_auto("x", "weird")


# ---------- detections ----------
def test_windows_chain_detections():
    ids = {a.rule_id for a in detect(simulate.windows_attack_chain(), "sysmon")}
    assert {"SOC-001", "SOC-002", "SOC-005", "SOC-006", "SOC-007"} <= ids


def test_linux_chain_detections():
    alerts = detect(simulate.linux_attack_chain(), "auth")
    ids = {a.rule_id for a in alerts}
    assert {"SOC-003", "SOC-004", "SOC-008", "SOC-009", "SOC-010"} <= ids
    assert sum(a.rule_id == "SOC-003" for a in alerts) == 1  # one alert per burst


def test_benign_no_alerts():
    assert detect(simulate.benign_windows(), "sysmon") == []
    assert detect(simulate.linux_benign(), "auth") == []


def test_threshold_not_met_below_count():
    lines = simulate.linux_attack_chain().splitlines()[:4]  # 4 failures < 5
    assert detect("\n".join(lines), "auth") == []


def test_threshold_window_respected():
    # 5 failures spread over > 120s must not alert
    lines = [f"Jan 15 09:{m:02d}:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"
             for m in range(0, 10, 2)]
    assert detect("\n".join(lines), "auth") == []


def test_mitre_mapping_present():
    for a in detect(simulate.windows_attack_chain(), "sysmon"):
        assert a.tactic != "Unknown" and a.technique != "Unknown"


def test_rule_validation(tmp_path):
    bad = tmp_path / "r.json"
    bad.write_text(json.dumps([{"id": "X", "title": "t", "type": "match", "level": 1, "severity": "high",
                                "technique": "T1059.001", "where": {"command_line": "("}}]))
    with pytest.raises(RuleError):
        load_rules(bad)
    bad.write_text("not json")
    with pytest.raises(RuleError):
        load_rules(bad)


def test_all_rule_techniques_known():
    from soc_lab.mitre import TECHNIQUES
    assert all(r["technique"] in TECHNIQUES for r in RULES)


# ---------- API ----------
@pytest.fixture()
def client():
    return TestClient(create_app())


def test_health_and_index(client):
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.get("/")
    assert r.status_code == 200 and "SOC Home Lab" in r.text


def test_simulate_then_alerts_and_stats(client):
    r = client.post("/api/simulate/windows_attack_chain")
    assert r.status_code == 200 and r.json()["total_alerts"] >= 5
    stats = client.get("/api/stats").json()
    assert stats["by_severity"]["critical"] >= 2
    assert client.get("/api/alerts?severity=critical").json()


def test_unknown_simulation_404(client):
    assert client.post("/api/simulate/nope").status_code == 404


def test_ingest_validation(client):
    assert client.post("/api/ingest", json={"text": ""}).status_code == 422
    assert client.post("/api/ingest", json={"text": "hello", "format": "bogus"}).status_code == 422
    assert client.post("/api/ingest", json={"text": "<Events><Event>"}).status_code == 400
    assert client.post("/api/ingest", json={"text": "nothing useful here", "format": "auth"}).status_code == 422


def test_ingest_real_payload(client):
    r = client.post("/api/ingest", json={"text": simulate.linux_attack_chain(), "format": "auth"})
    assert r.status_code == 200 and r.json()["total_alerts"] >= 4


def test_triage_workflow_persists_across_ingest(client):
    client.post("/api/simulate/linux_attack_chain")
    a = client.get("/api/alerts").json()[0]
    r = client.patch(f"/api/alerts/{a['id']}", json={"status": "investigating",
                                                    "classification": "true_positive", "note": "confirmed"})
    assert r.status_code == 200
    client.post("/api/simulate/benign_windows")  # triggers re-detection
    kept = [x for x in client.get("/api/alerts").json() if x["rule_id"] == a["rule_id"]
            and x["event_ids"] == a["event_ids"]][0]
    assert kept["classification"] == "true_positive" and kept["notes"] == ["confirmed"]


def test_triage_rejects_bad_values(client):
    client.post("/api/simulate/linux_attack_chain")
    assert client.patch("/api/alerts/1", json={"status": "hacked"}).status_code == 422
    assert client.patch("/api/alerts/9999", json={"status": "new"}).status_code == 404


def test_alert_detail_has_playbook_and_mitre_link(client):
    client.post("/api/simulate/windows_attack_chain")
    a = client.get("/api/alerts").json()[0]
    d = client.get(f"/api/alerts/{a['id']}").json()
    assert d["playbook"] and d["mitre_url"].startswith("https://attack.mitre.org/techniques/")
    assert d["triggering_events"]


def test_reset(client):
    client.post("/api/simulate/windows_attack_chain")
    client.post("/api/reset")
    assert client.get("/api/stats").json()["events"] == 0


def test_events_filter_and_limit_clamp(client):
    client.post("/api/simulate/windows_attack_chain")
    assert len(client.get("/api/events?q=schtasks").json()) >= 1
    assert len(client.get("/api/events?limit=-5").json()) == 1
