# wazuh-migrate

A command-line tool that converts Wazuh 4.x XML custom rules into Wazuh 5.x Sigma-format rules (WCS field names).

**Status: early development**

## Install for development

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

## Migration readiness report

```powershell
wazuh-migrate convert my_rules.xml --ruleset C:\path\to\4.x\ruleset\rules --auto-product --out out --html
```

`out/report.html` is one offline file: totals, a work estimate (rules grouped by what blocks them,
with what to do in Wazuh 5 from `data/recommendations.yaml`), and one section per rule. Nothing is
sent over the network.

## Third-party data

`src/wazuh_migrate/data/mitre_attack.json` is built from MITRE ATT&CK® by `tools/update_mitre.py`.
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
Corporation. The license text is in the JSON file (`license`) and at
https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt.
