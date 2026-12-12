# siem-rules-upgrade

[![tests](https://github.com/hackers-dot/siem-rules-upgrade/actions/workflows/tests.yml/badge.svg)](https://github.com/hackers-dot/siem-rules-upgrade/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/siem-rules-upgrade)](https://pypi.org/project/siem-rules-upgrade/)
[![Python](https://img.shields.io/pypi/pyversions/siem-rules-upgrade)](https://pypi.org/project/siem-rules-upgrade/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**A Wazuh 5 migration readiness tool for your custom Wazuh 4.x rules.** For every custom rule it
tells you what will break in Wazuh 5 and what to do about it, and writes Wazuh 5 (Sigma-format) YAML
only where the conversion is provably safe.

> siem-rules-upgrade is an unofficial, independent community tool for Wazuh. It is **not affiliated
> with or endorsed by Wazuh, Inc.** "Wazuh" is a trademark of Wazuh, Inc. and is used here only to say which product
> this tool works with.

Status: **0.1.0, alpha.** Not yet validated against a live Wazuh 5 install (see [Limitations](#limitations)).

<!-- TODO(maintainer): add a screenshot of the HTML report, e.g. docs/img/report.png -->
![Screenshot of the HTML readiness report (placeholder)](docs/img/report.png)

## Why it exists

Wazuh 5 replaces the 4.x XML rules with Sigma-format rules on the Wazuh Common Schema (WCS). The
official [migration planning page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html)
says:

> "You can't migrate custom Wazuh 4.x rules and decoders in XML format to Wazuh 5.x. Recreate the
> required detection content using the Wazuh 5.x content management."

So every SOC with custom rules has to rewrite them by hand. Before you start, you need to know how
many rules are affected, why each one breaks, and which fixes need a Wazuh 5 lab. siem-rules-upgrade
answers that for your own rules, offline, in one HTML report.

## Quick start

Requires Python 3.11 or newer.

```bash
pip install siem-rules-upgrade
```

Copy two folders from your Wazuh 4.x manager (read-only, nothing is changed there):

```bash
# on the manager
sudo tar czf ruleset.tgz -C /var/ossec/ruleset rules     # the default rules (parents of yours)
sudo tar czf custom.tgz  -C /var/ossec/etc rules         # your custom rules
```

Unpack both on your workstation, then run:

```bash
siem-rules-upgrade convert custom/rules --ruleset ruleset/rules --auto-product --out out --html
```

Open `out/report.html` in a browser. `out/report.json` has the same results for scripts, and
`out/rule_<id>.yml` is written for every rule that has Wazuh 5 YAML.

Useful options: `--product "<your integration title>"` sets `logsource.product` yourself;
`--wcs-fields fields.csv` checks every output field against your copy of the WCS field list.

## What it does, step by step

1. **Parse** your 4.x XML exactly as Wazuh 4.x reads it (repeated tags are concatenated, XML
   entities are not decoded, edge spaces are kept). Anything it does not understand is listed,
   never dropped.
2. **Flatten** the `if_sid` chains. Wazuh 5 has no parent rules, so each rule must carry the
   conditions of all its ancestors; a rule with several parents becomes several OR-ed paths.
3. **Translate patterns** (`osmatch`, `osregex`, `pcre2`) into Wazuh 5 modifiers or `re` only where
   the 4.x behaviour was verified with `wazuh-logtest`. Unverified syntax blocks the rule.
4. **Map fields** to WCS only through [`data/field_map.yaml`](src/siem_rules_upgrade/data/field_map.yaml),
   where each row cites an official source. Known 4.x decoders and integrations become
   `wazuh.integration.name` (e.g. `sshd` → `system-auth`, `office365` → `o365`).
5. **Convert only when provably safe.** Each rule gets one status:
   - `converted`: YAML written, every part backed by verified or documented facts;
   - `needs_review`: YAML written, plus a todo list for a human (for example, choose between two
     candidate fields);
   - `not_converted`: no YAML; the blocking reasons say why.
6. **Explain everything else.** The HTML report groups rules by what blocks them (the "work
   estimate"), and gives each reason a plain explanation, what to do in Wazuh 5, the official doc
   link, and whether a live Wazuh 5 check is needed. MITRE technique and tactic names are filled
   from a bundled copy of MITRE ATT&CK.

## How it was verified (honest numbers)

- **4.x pattern behaviour, against real Wazuh 4.14.11.** A dev-only oracle sent test strings
  through `wazuh-logtest`: 61 experiments, 211 strings, including 11 control experiments that first
  confirmed the documented behaviour. Results are replayed in the test suite
  ([notes section 8.4](docs/wazuh5-format-notes.md#84-verified-on-wazuh-41411-2026-12-11)).
- **Differential test.** Two runs of 200 patterns each, sampled from the default 4.x ruleset,
  compared our translation with `wazuh-logtest`: 1256 strings (1251 agree, 0 disagree,
  5 inconclusive) and 1341 regex strings (1318 agree, 0 disagree, 23 inconclusive). This checks
  that we reproduce **4.x** matching; it does not test Wazuh 5.
- **Default 4.x ruleset (4518 rules), as a stress test:** 0 converted, 133 needs_review,
  4385 not_converted. Most default rules depend on free-text `<match>` or on Windows header fields
  that have no documented Wazuh 5 field yet. (You do not need to migrate these; Wazuh 5 ships its
  own standard content. The run shows what blocks rules that inherit from them.)
- **A 20-rule benchmark of typical SOC custom rules**
  ([samples/benchmark/custom_rules.xml](samples/benchmark/custom_rules.xml)): 0 converted,
  1 needs_review, 19 not_converted. Main blockers: Windows header fields (7 rules), free-text
  parents (6), unmapped integration fields (4), correlation (3).

In 0.1, the value is mostly the **readiness report**, not the YAML. Expect almost no rule to
convert fully yet.

## Limitations

- **Not validated against a live Wazuh 5.** Field mappings come from the official docs and the WCS
  field list; whether the 5.x decoders really fill those fields still needs Log test on a Wazuh 5
  install.
- **Windows header fields** (`win.system.providerName`, `channel`, `severityValue`) used by every
  default Windows parent rule have no documented Wazuh 5 field. The likely answer
  (`wazuh.integration.name: windows` plus `event.code`) is unverified, so these rules are blocked.
- **Free-text parents:** `<match>` / `<regex>` search the raw log, which Wazuh 5 does not index.
  Rules that inherit them (most sshd, sudo, su rules) need decoded fields instead.
- **Correlation rules** (`frequency`, `timeframe`, `if_matched_sid`, `same_*`) have no Wazuh 5 rule
  equivalent; the official alternative is an Alerting monitor, which this tool does not generate.
- Also not handled: `if_group` parents, CDB lists, `if_fts`, compliance mapping (old PCI DSS
  numbering), integration-specific fields such as `aws.*`, `office365.*`, `github.*`.

## Privacy

siem-rules-upgrade works fully offline. It reads your files and writes the output folder; it never
sends rule content, or anything else, over the network. The HTML report loads no external
scripts, styles or fonts. (Only the maintainer script `tools/update_mitre.py` downloads MITRE's
public ATT&CK data, and it sends nothing.)

## Roadmap for 0.2

- Validate the field map and Log test results on a Wazuh 5.0 lab install.
- Resolve the Windows header fields once verified.
- Generate Alerting monitor definitions for frequency rules.
- Flatten `if_group` parents.
- Suggest decoded-field rewrites for common free-text parents (sshd, sudo).
- More official field mappings for AWS, Office 365 and GitHub, each with a source.

## Documentation

- [Research notes: Wazuh 5 rule format, WCS fields, verified 4.x behaviour](docs/wazuh5-format-notes.md)
- [Problems found in Wazuh's own ruleset and docs](docs/upstream-findings.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
  [Releasing](docs/RELEASING.md)

## Development

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

## License and attribution

siem-rules-upgrade is released under the [MIT License](LICENSE). It contains no Wazuh rule files; your
ruleset is read at runtime only.

`src/siem_rules_upgrade/data/mitre_attack.json` is built from MITRE ATT&CK® (Enterprise, v20.1) by
`tools/update_mitre.py`. © 2026 The MITRE Corporation. This work is reproduced and distributed with
the permission of The MITRE Corporation. The license text is in the JSON file (`license`) and at
https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt.
