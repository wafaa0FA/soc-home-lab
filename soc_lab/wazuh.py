"""Minimal Wazuh integration (standard library only).

* Manager REST API (port 55000): authenticate, run `logtest` against a rule set.
* Indexer (OpenSearch, port 9200): pull generated alerts from ``wazuh-alerts-*``.

Configuration is read from environment variables (see .env.example). TLS: provide
``WAZUH_CA_CERT`` (the lab's root-ca.pem) to verify the server certificate chain. Without
it, verification is only skipped when ``WAZUH_INSECURE_TLS=1`` AND the host is loopback.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from .mitre import lookup
from .models import Alert, Event

LEVEL_TO_SEVERITY = [(13, "critical"), (10, "high"), (7, "medium"), (0, "low")]
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class WazuhError(RuntimeError):
    pass


@dataclass
class WazuhConfig:
    api_url: str = "https://127.0.0.1:55000"
    api_user: str = ""
    api_password: str = ""
    indexer_url: str = "https://127.0.0.1:9200"
    indexer_user: str = ""
    indexer_password: str = ""
    ca_cert: str = ""          # CA for the indexer certificate
    api_ca_cert: str = ""      # CA for the manager API certificate
    insecure_tls: bool = False

    @classmethod
    def from_env(cls) -> "WazuhConfig":
        e = os.environ
        return cls(
            api_url=e.get("WAZUH_API_URL", cls.api_url),
            api_user=e.get("WAZUH_API_USER", ""),
            api_password=e.get("WAZUH_API_PASSWORD", ""),
            indexer_url=e.get("WAZUH_INDEXER_URL", cls.indexer_url),
            indexer_user=e.get("WAZUH_INDEXER_USER", ""),
            indexer_password=e.get("WAZUH_INDEXER_PASSWORD", ""),
            ca_cert=e.get("WAZUH_CA_CERT", ""),
            api_ca_cert=e.get("WAZUH_API_CA_CERT", ""),
            insecure_tls=e.get("WAZUH_INSECURE_TLS") == "1",
        )

    @property
    def configured(self) -> bool:
        return bool(self.api_user and self.api_password and self.indexer_user and self.indexer_password)


def _ssl_context(cfg: WazuhConfig, url: str) -> ssl.SSLContext:
    host = urllib.parse.urlparse(url).hostname or ""
    cafile = cfg.api_ca_cert if url.startswith(cfg.api_url) else cfg.ca_cert
    if cafile:
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = False  # lab certs are issued for container hostnames, chain is still verified
        return ctx
    if cfg.insecure_tls and host in LOOPBACK:
        return ssl._create_unverified_context()  # noqa: S323 - explicit opt-in, loopback only
    raise WazuhError("TLS verification not configured: set WAZUH_CA_CERT / WAZUH_API_CA_CERT (or WAZUH_INSECURE_TLS=1 for loopback)")


def _request(cfg: WazuhConfig, url: str, method: str = "GET", body: Any = None,
             headers: dict[str, str] | None = None, timeout: int = 15) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=_ssl_context(cfg, url), timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as exc:
        raise WazuhError(f"HTTP {exc.code} from {urllib.parse.urlparse(url).path}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WazuhError(f"cannot reach {urllib.parse.urlparse(url).netloc}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw.decode(errors="replace")


def _basic(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def api_token(cfg: WazuhConfig) -> str:
    tok = _request(cfg, cfg.api_url + "/security/user/authenticate?raw=true", "POST",
                   headers={"Authorization": _basic(cfg.api_user, cfg.api_password)})
    if not isinstance(tok, str) or len(tok) < 20:
        raise WazuhError("unexpected authentication response")
    return tok


def manager_info(cfg: WazuhConfig) -> dict[str, Any]:
    tok = api_token(cfg)
    d = _request(cfg, cfg.api_url + "/?pretty=false", headers={"Authorization": f"Bearer {tok}"})
    return d.get("data", {})


def logtest(cfg: WazuhConfig, event: str, location: str = "EventChannel", log_format: str = "json",
            token: str | None = None, session: str | None = None) -> dict[str, Any]:
    """Run an event through the manager's rules; returns the decoded `data` section."""
    tok = api_token(cfg)
    body: dict[str, Any] = {"event": event, "log_format": log_format, "location": location}
    if session:
        body["token"] = session
    d = _request(cfg, cfg.api_url + "/logtest", "PUT", body, {"Authorization": f"Bearer {tok}"})
    return d.get("data", {})


def fetch_alerts(cfg: WazuhConfig, size: int = 200, rule_prefix: str | None = None) -> list[dict[str, Any]]:
    size = max(1, min(size, 1000))
    query: dict[str, Any] = {"match_all": {}}
    if rule_prefix:
        query = {"prefix": {"rule.id": rule_prefix}}
    body = {"size": size, "sort": [{"timestamp": "desc"}], "query": query}
    d = _request(cfg, cfg.indexer_url + "/wazuh-alerts-*/_search", "POST", body,
                 {"Authorization": _basic(cfg.indexer_user, cfg.indexer_password)})
    return d.get("hits", {}).get("hits", [])


def _severity(level: int) -> str:
    return next(s for lv, s in LEVEL_TO_SEVERITY if level >= lv)


def hit_to_event_alert(hit: dict[str, Any], event_id: int, alert_id: int) -> tuple[Event, Alert]:
    src = hit.get("_source", {})
    rule, agent = src.get("rule", {}), src.get("agent", {})
    ed = src.get("data", {}).get("win", {}).get("eventdata", {})
    level = int(rule.get("level", 0))
    mitre = rule.get("mitre", {})
    tid = (mitre.get("id") or [""])[0]
    tname, tactic = lookup(tid)
    if tid and tname == "Unknown":  # technique outside the lab's curated list: use Wazuh's own labels
        tname = (mitre.get("technique") or ["Unknown"])[0]
        tactic = (mitre.get("tactic") or ["Unknown"])[0]
    host = agent.get("name") or src.get("manager", {}).get("name", "wazuh")
    ts = src.get("timestamp", "")
    ev = Event(id=event_id, timestamp=ts, source="wazuh", host=host, category="process" if ed else "other",
               action=rule.get("description", "wazuh_alert"), user=ed.get("user", ""), process=ed.get("image", ""),
               command_line=ed.get("commandLine", ""), parent_process=ed.get("parentImage", ""),
               src_ip=src.get("data", {}).get("srcip", ""), raw={"wazuh_id": hit.get("_id"), "rule": rule})
    al = Alert(id=alert_id, rule_id=f"WZ-{rule.get('id', '?')}", title=rule.get("description", "Wazuh alert"),
               severity=_severity(level), level=level, technique_id=tid or "n/a", technique=tname or "n/a",
               tactic=tactic or "n/a", host=host, event_ids=[event_id], timestamp=ts,
               description=f"Wazuh rule {rule.get('id')} (level {level}) fired on agent {host}.")
    return ev, al
