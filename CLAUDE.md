# siem-rules-upgrade
Goal: a CLI that converts Wazuh 4.x XML custom rules into Wazuh 5.x Sigma-format rules (WCS field names).

Rules for working in this repo:
- Python 3.11+, src layout, Typer for the CLI, pytest for tests.
- Never copy Wazuh's default ruleset files into this repo (they are GPLv2). Read them from the user's Wazuh install at runtime.
- The tool must work fully offline and never send rule content over the network.
- Never silently drop anything: unsupported constructs go into the report with a reason.
- Verify Wazuh 5 field names and format against docs/references.md. Do not guess.
- Keep functions small and simple, with docstrings, and write tests for each one.
- The maintainer is a student: explain every change in simple words.
