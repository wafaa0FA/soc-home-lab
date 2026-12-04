# Sysmon configuration (not vendored)

Sysmon was **not** successfully installed during development (see `docs/wazuh-integration.md`, "Sysmon status").
When you run the lab on a machine where Sysmon installs, download a community configuration yourself and
review it before use, for example SwiftOnSecurity's `sysmon-config`:

    https://github.com/SwiftOnSecurity/sysmon-config  (sysmonconfig-export.xml)

The configuration used in the attempted install had SHA-256
`055febc600e6d7448cdf3812307275912927a62b1f94d0d933b64b294bc87162`.
It is not redistributed here because its licence terms were not reviewed.
