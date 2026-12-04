# Security Policy

This is a defensive, educational laboratory project.

- Report vulnerabilities by opening a private security advisory on the repository once published.
- The server binds to `127.0.0.1` by default and has **no authentication**. Do not expose it to untrusted networks.
- Attack "simulations" only generate synthetic text log lines (RFC 5737 documentation IPs, fictional hosts). They never execute commands or open network connections.
- Sysmon XML input is rejected if it contains DTD/entity declarations; input sizes are capped.
