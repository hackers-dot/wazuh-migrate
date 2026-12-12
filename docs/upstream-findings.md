# Findings in Wazuh itself

Problems in Wazuh's own ruleset and documentation that we found while building siem-rules-upgrade.
Each has evidence that anyone can re-check. Checked on 2026-12-11.

Versions used:

- Lab manager: Wazuh v4.14.11 (`wazuh-control info`: `WAZUH_VERSION="v4.14.11"`, `WAZUH_REVISION="rc2"`).
- Ruleset copy at `C:\Users\akbas\wazuh-ruleset\rules`. `0915-win-powershell_rules.xml` has the same SHA-256 as the lab manager's `/var/ossec/ruleset/rules/` copy (`b358b3c4…0739f`).

---

## 1. `0998-aws-security-hub-rules.xml`: four small mistakes

Reported upstream: **PR https://github.com/wazuh/wazuh/pull/42382** ("Fix typos in AWS Security Hub rules", open, created 2026-12-11).

| Line | What is wrong | Effect |
|---|---|---|
| 232 | Rule 99835 matches `aws.finding.ProductName` = `Health`, but its description is "AWS Security Hub - Amazon Inspector findings." (copied from rule 99834, which matches `Inspector`) | Alerts for AWS Health findings show the wrong product name |
| 429 | Rule 99854 description has a double space: "AWS Security Hub -  Amazon Redshift…" | Cosmetic |
| 479 | Rule 99859 lists `nist_800_53_AC.6` twice in `<group>` | Duplicate compliance tag |
| 490 | A stray `,` before the closing `</group>` (`,</group>`) | The file is not valid for strict XML parsers. Wazuh's own reader tolerates it; siem-rules-upgrade reports it as the warning "stray text ',' ignored" |

**Note on the PR itself:** the PR description says rule 99835 becomes "AWS Security Hub - **AWS** Health findings.", but the PR's diff writes "AWS Security Hub - **Amazon** Health findings." The AWS service is called "AWS Health", so the diff probably needs to match the description.

**Note on the lab VM:** its `/var/ossec/ruleset/rules/0998-aws-security-hub-rules.xml` was edited at 2026-12-11 06:54:57 UTC and contains exactly the PR's diff (SHA-256 `8b321039…6f99`, the original is `f9703a1e…d3f4`). Only descriptions and groups differ, so no oracle result depends on it. Restore the snapshot (or the package file) to get a stock 4.14.11 ruleset.

## 2. Rule 91821 lists itself as a parent

`0915-win-powershell_rules.xml`, lines 196-197:

```xml
<rule id="91821" level="4">
  <if_sid>91820, 91821</if_sid>
```

`if_sid` with several ids means "either parent" (4.x rules page, `if_sid`: "The rule 100110 is triggered when either of the parent rules has matched"). The branch "91821 is its own parent" can never be the first match, so it is dead at best, and a cycle for any tool that walks the rule tree. `siem-rules-upgrade flatten` reports it as `ERROR if_sid cycle: 91821 -> 91821` and keeps only the 91820 branch. The second id was probably meant to be a different rule.

## 3. 4.x regex docs: "there is no syntax to match a literal … plus" is not what 4.14.11 does

The [4.x regex page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html), OS_Regex "Limitations", says:

> there is no syntax to match a literal caret, asterisk or plus (although \p will match asterisk or plus, along with some other characters)

and "The * and + modifiers can only be applied to backslash expressions, not bare characters (e.g. \d+ is supported, 0+ is not)".

On Wazuh 4.14.11 (wazuh-logtest, raw results in `tests/fixtures/oracle_wazuh_4.14.11.json`):

| Pattern (`<regex>`, osregex) | String | Result |
|---|---|---|
| `0+` | `0+` | **match** |
| `0+` | `0`, `00`, `+`, `1` | no match |
| `(1)+` | `1+` | **match** |
| `(1)+` | `1`, `11`, `(1)+` | no match |
| `1^2` | `1^2` | **match** |
| `1^2` | `12`, `1 2`, `^` | no match |

So a `+` after a bare character or after `)` **is** a literal plus, and a `^` that is not at the start is a literal caret. The docs could say this instead of "no syntax".
