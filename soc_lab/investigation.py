"""Investigation playbooks and alert context assembly."""
from __future__ import annotations

from .models import Alert, Event

PLAYBOOKS = {
    "Execution": ["Identify the parent process and how the process was launched.",
                  "Decode/inspect the command line; check for download or obfuscation.",
                  "Review other processes started by the same user within 15 minutes.",
                  "Contain the host in the lab network if malicious intent is confirmed."],
    "Credential Access": ["Confirm which account and host were targeted.",
                          "Check for follow-on logins using the same account.",
                          "Plan credential reset for affected accounts.",
                          "Search for dump files or tooling on disk."],
    "Persistence": ["Enumerate the persistence artefact (task, run key, account).",
                    "Identify who created it and when; compare to change records.",
                    "Remove the artefact only after evidence is preserved."],
    "Defense Evasion": ["Preserve remaining logs and forward copies to central storage.",
                        "Identify the actor and the actions immediately before the evasion.",
                        "Treat the host as compromised until proven otherwise."],
    "Initial Access": ["Review the source IP reputation and geography.",
                       "Check preceding failed attempts and timing.",
                       "Force credential reset and revoke active sessions."],
    "Privilege Escalation": ["Verify the user is authorised for the command in sudoers.",
                             "Review commands executed in the elevated session."],
    "Command and Control": ["Identify the remote host and payload retrieved.",
                            "Check for outbound connections to the same destination.",
                            "Block the destination at the lab firewall."],
}


def build_context(alert: Alert, events: list[Event]) -> dict:
    by_id = {e.id: e for e in events}
    triggering = [by_id[i].to_dict() for i in alert.event_ids if i in by_id]
    related = [e.to_dict() for e in events
               if e.host == alert.host and e.id not in alert.event_ids
               and any(e.user and e.user == t["user"] for t in triggering if t["user"])][:20]
    return {
        "alert": alert.to_dict(),
        "triggering_events": triggering,
        "related_events": related,
        "playbook": PLAYBOOKS.get(alert.tactic, ["Triage the alert and gather more evidence."]),
        "mitre_url": "https://attack.mitre.org/techniques/" + alert.technique_id.replace(".", "/") + "/",
    }
