"""Small, curated MITRE ATT&CK reference (subset used by the lab's rules)."""

TECHNIQUES = {
    "T1059.001": ("PowerShell", "Execution"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1218.011": ("Rundll32", "Defense Evasion"),
}


def lookup(technique_id: str) -> tuple[str, str]:
    return TECHNIQUES.get(technique_id, ("Unknown", "Unknown"))
