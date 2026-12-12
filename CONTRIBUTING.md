# Contributing to siem-rules-upgrade

Thanks for helping. siem-rules-upgrade is a community project, not affiliated with or endorsed by
Wazuh, Inc.

## Run the tests

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

All tests must pass on Linux and Windows, Python 3.11 to 3.14 (CI runs this matrix).

Optional, slower check: convert your own copy of the 4.x default ruleset and make sure every
reason has a recommendation:

```bash
SIEM_RULES_UPGRADE_RULESET=/path/to/ruleset/rules pytest tests/test_report.py
```

## Ground rules

- **Never add Wazuh's files to this repository.** The 4.x default ruleset (`/var/ossec/ruleset`)
  is GPLv2 and the WCS `fields.csv` from wazuh-indexer-plugins is AGPL-3.0. siem-rules-upgrade is MIT,
  so it reads those files from the user's disk at runtime only. Test rules must be written by you.
  Short quotes from the documentation, with a link, are fine.
- **No guessing.** Every Wazuh 5 fact (field name, value, behaviour) needs an official source.
  Unknown things are reported to the user, never silently converted.
- **Never drop anything silently.** A construct the converter cannot handle becomes a blocking
  reason or a todo, and every new reason needs an entry in `src/siem_rules_upgrade/data/recommendations.yaml`
  (the tests check this).
- **Offline.** The tool must never send rule content over the network.
- Keep functions small, with docstrings, and add a test for each one.

## Propose a field mapping (`data/field_map.yaml`)

Open a "Field mapping evidence" issue, or a pull request that adds one row:

```yaml
win.eventdata.targetUserName:
  wcs_field: user.target.name
  confidence: candidate           # candidate | ambiguous | none
  reason: One sentence on what the official source shows.
  source: https://documentation.wazuh.com/5.0-rc/...   # must be an official https link
```

- `source` must be an official Wazuh page (documentation.wazuh.com, or a tagged file in a
  github.com/wazuh repository). A blog post, forum answer or your own test alone is not enough,
  but Log test output from a Wazuh 5 install is welcome as extra evidence in the issue.
- The WCS field must exist in the official `fields.csv`; check with
  `siem-rules-upgrade check-fields --wcs-fields fields.csv`.
- Use `ambiguous` with `alternatives:` when the docs allow more than one field, and `none` with a
  reason when there is evidence that no field exists.
- Integration names go in `data/product_map.yaml` with the same rules (title + official source).

## Pull requests

- One topic per pull request, with tests.
- Explain the change in simple words; say which official source backs it.
- Update `CHANGELOG.md` under "unreleased".
