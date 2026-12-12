# Security policy

## Supported versions

Only the latest release of siem-rules-upgrade gets security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and click
**Report a vulnerability** (GitHub private vulnerability reporting):
https://github.com/hackers-dot/siem-rules-upgrade/security/advisories/new

Please include the version, how to reproduce it, and what an attacker could do. If your report
needs a rule file, write a minimal one yourself; do not send real production rules or logs.

You should get a reply within 7 days. When a fix is ready it will be released and credited to you
(unless you prefer not to be named).

## Scope

Examples of what we care about:

- Rule content that can run code or scripts in the HTML report (it must always be escaped).
- Any network access with rule content (the tool must be fully offline).
- Reading or writing files outside the input and output paths.

siem-rules-upgrade is a community project, not affiliated with or endorsed by Wazuh, Inc.
Vulnerabilities in Wazuh itself should go to Wazuh: https://github.com/wazuh/wazuh/security/policy
