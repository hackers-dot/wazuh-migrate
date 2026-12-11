# Wazuh 5.x rule format: research notes

Research date: 2026-12-11. Purpose: the facts our converter must follow. No code in this step.

How to read this file:

- Every fact has its official source link next to it.
- **UNKNOWN - needs verification** means no official page we found says it. We do not guess.
- "Candidate" in the field table means a WCS field whose *official description* matches the 4.x field. It is **not** an official 4.x → 5.x mapping (see section 4).

## 0. Sources and versions

- All Wazuh 5 pages used are the **5.0-rc** docs. Every one of them shows the banner "This documentation covers an upcoming release that is still under development." ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)). Details may still change before the final release.
- **5.0-beta vs 5.0-rc:** every `5.0-beta` URL we tried returns `301` and redirects to the same page under `5.0-rc`. Examples:
  - `/5.0-beta/user-manual/data-analysis/rules.html` → `/5.0-rc/user-manual/data-analysis/rules.html`
  - `/5.0-beta/user-manual/wazuh-indexer/wazuh-sigma-rules.html` → `/5.0-rc/...`
  - `/5.0-beta/migration-to-5x/transition-plan.html` → `/5.0-rc/...`
  - `/5.0-beta/index.html` → `/5.0-rc/index.html`

  The beta text is no longer published separately, so **differences between beta and rc: UNKNOWN - needs verification** (cannot be checked from official sources today). We checked this with `curl -I` on 2026-12-11.
- Some pages were read in full: the rules, Sigma rules, migration, WCS overview, Content Manager, space, detectors and detection-workflow pages, the indexer API spec files, and the 4.x rules and regex pages. On the long WCS field-set pages, only the table rows for the fields in section 4 were checked.
- Pages:
  - Wazuh 5 rule format: https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html
  - Wazuh Sigma rules (indexer): https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html
  - Migration planning: https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html
  - Detection workflow: https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detection-workflow.html
  - Spaces: https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/space.html
  - Detectors: https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detectors.html
  - Content Manager: https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/modules/content-manager.html
- WCS pages:
  - How WCS works: https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wcs-works.html
  - How Wazuh uses WCS fields: https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html
  - Key WCS fields: https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/key-wcs-fields.html
  - Field reference: https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference.html
- Indexer API, from the OpenAPI files behind https://documentation.wazuh.com/5.0-rc/user-manual/indexer-api/reference.html:
  - https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml
  - https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/security_analytics_api.yml
- WCS source, official GitHub org: https://github.com/wazuh/wazuh-indexer-plugins/tree/v5.0.0-rc2/wcs
- Wazuh 4.x pages:
  - Rules syntax: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
  - Regex syntax: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html

---

## 1. Rule file structure

Rules are "written in Sigma format with Wazuh-specific extensions for metadata, MITRE ATT&CK mapping, compliance mapping, and dynamic placeholders" ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)).

### Top-level fields

Source: the "Top-level fields" table on the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | String | Yes | UUIDv4. "Wazuh assigns a new random UUID when you create the rule and replaces the value you write." |
| `status` | String | Yes | `experimental`, `test`, `stable`, `deprecated`, `unsupported` |
| `level` | String | Yes | `informational`, `low`, `medium`, `high`, `critical` |
| `detection` | Object | Yes | selections, keywords, condition |
| `logsource` | Object | Yes | see section 3 |
| `metadata` | Object | Yes | authorship and lifecycle |
| `sigma_id` | String | No | original Sigma UUID, kept when importing |
| `enabled` | Boolean | No | default `true` |
| `tags` | Array | No | e.g. `attack.initial-access` |
| `falsepositives` | Array | No | |
| `mitre` | Object | No | |
| `compliance` | Object | No | |

- **Severity names:** the only allowed `level` values are the five above. The finding field `wazuh.rule.level` uses the same names ([key WCS fields](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/key-wcs-fields.html)).
- **`status` case:** values "are not case-sensitive" ([Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html)).
- **Mapping 4.x levels 0–15 to these five names:** **UNKNOWN - needs verification**. No official page gives a mapping. The [migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html) does not mention levels.
- **`enabled: false`:** "Disabled rules are not evaluated by detectors" ([Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html)).

### `metadata` block

Source: the "Metadata" table on the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

- `title`: **required**.
- Optional: `author`, `date`, `modified`, `description`, `references`, `documentation`, `supports`.
- `date` and `modified` are "Auto-managed".
- "nothing in metadata affects whether a rule fires".
- Titles should avoid prefixes like "Detects when…".

### `mitre` block

Source: [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

- It has `tactic`, `technique` and `subtechnique`. Each is "an object with two arrays, `id` and `name`, given in matching order".
- "Use empty arrays for both if no subtechnique applies."

### `compliance` block

Source: [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

- Each key is a framework, and each value is an array of requirement ID strings.
- Keys listed: `gdpr`, `pci_dss`, `cmmc`, `nist_800_53`, `nist_800_171`, `hipaa`, `iso_27001`, `nis2`, `tsc`, `fedramp`.

### Dynamic placeholders

Source: [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

- `{{ field.path }}` placeholders are allowed only in `title`, `tags`, `mitre.*` and `compliance.*`.
- "In the detection block, neither selection nor condition is ever interpolated."
- The [migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html) says: "In rule titles, replace `$(field)` references with `{{ <WCS_FIELD> }}` placeholders."

### Discrepancies between official sources (important)

| Topic | Source A | Source B |
|---|---|---|
| `id` required? | Required ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)) | Optional ([Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html)). The API "Create Rule" schema `RuleResourceCreate` has no `id` property: "The server generates the UUID" ([content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml)) |
| `mitre` shape | `tactic: {id: [...], name: [...]}` ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)) | `MitreMapping.tactic` is `type: array` of strings, and the example is `tactic: ["TA0001"]` ([content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml)) |
| `logsource` keys | `product`, `category`, `service`, `definition` ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)) | API schema `logsource` has only `product` and `category`, with `additionalProperties: false` ([content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml)) |
| `tags`, `falsepositives` | Allowed ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)) | Not in `RuleResourceCreate`, which has `additionalProperties: false` ([content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml)) |
| `metadata.author` | Optional ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)) | Required in `RuleResource` (update) but not in `RuleResourceCreate` ([content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml)) |

Which source the live server actually enforces: **UNKNOWN - needs verification** (test on a real 5.0 install).

### Minimal valid example

The YAML below is assembled from the *required* fields in the table above. **It is not copied from an official example and has not been validated against a live server.**

```yaml
id: 00000000-0000-4000-8000-000000000000   # Wazuh replaces this on create
status: experimental
level: medium
logsource:
  product: custom-integration               # must equal the integration's metadata.title
metadata:
  title: Example rule
detection:
  selection:
    event.action: example-action
  condition: selection
```

For a complete official example, see "Wazuh rule sample" on the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html) and "Create a custom rule" on the [detection-workflow page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detection-workflow.html).

---

## 2. Detection syntax

All facts in this section come from the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html) unless another source is named.

- **Structure:** a `detection` block is "one or more named selections (or keywords) and a condition".
- **A list of values for one field = OR:** "Field list (implicit OR)".
- **Several fields in one selection = AND:** "Field dictionary (implicit AND)".
- **Keywords:** "value-only searches across all event fields". Items are OR-ed. See section 5 for how this relates to `event.original`.
- **Condition operators:** `and`, `or`, `not` and brackets `( )`. "Each identifier in the condition must correspond to a named selection defined in the same detection object." The [Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html) lists the same operators.
- **`1 of …`, `all of …`, `all of them`, wildcard selection names (`selection_*`):** not documented on any Wazuh page → **UNKNOWN - needs verification**. The pages only link to the generic Sigma spec.
- **Field validation:** "All fields referenced in the detection block are validated against the Wazuh Common Schema (WCS). If a field name does not exist in the schema, the detection engine rejects the rule". The [Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html) says the same.

### Supported modifiers

Source: "Modifiers" table on the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html). Modifiers can be chained (`field|mod1|mod2: value`).

| Modifier | Meaning (from the page) |
|---|---|
| `contains` | "Wildcards are inserted around the value." |
| `startswith` / `endswith` | wildcard at end / at start |
| `base64`, `base64offset` | encode before compare; `base64offset` "typically chained with contains" |
| `wide` | UTF-16; "cannot be the final modifier" |
| `windash` | expands `-`, `/`, –, —, ― |
| `re` | PCRE; sub-flags `re\|i`, `re\|m`, `re\|s` |
| `cidr` | IPv4 and IPv6 (standard, compressed, CIDR) |
| `exists` | `true` / `false` |
| `all` | list becomes AND; "Cannot be applied to single-item lists" |
| `lt`, `lte`, `gt`, `gte` | numeric comparison |

Things the pages do not say:

- Other Sigma modifiers (for example `utf16le`, `expand`, `fieldref`, `cased`): not listed → **UNKNOWN - needs verification**.
- Case sensitivity of a plain value or of `contains`: **UNKNOWN - needs verification**. The `re|i` flag suggests `re` is case-sensitive by default, but this is not stated.
- Wildcards (`*`, `?`) written inside a plain value: **UNKNOWN - needs verification**.

---

## 3. `logsource`

Source: "Log source" section of the [rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html).

- **`product`:** required. It "Must hold the same value as `metadata.title` from the integration it belongs to." The Content Manager "rejects a rule whose `logsource.product` does not match, with 400 Bad Request", and the value "decides which detector evaluates the rule" ([Sigma rules page](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/wazuh-sigma-rules.html)).
- **`category`, `service`, `definition`:** optional. The rules page gives example values only, not an enumerated list:
  - `category`: `authentication`, `process_creation`, `application`, `webserver`, `firewall`
  - `service`: `sshd`, `security`, `syslog`, `kerberos`
  - Remember that the API schema allows only `product` and `category` (see the discrepancies table in section 1).
- **No effect on matching:** "The logsource block does not directly affect detection matching … logsource is metadata that ties the rule to an integration and organizes it within the Content Manager."
- **Complete list of valid values:** none published → **UNKNOWN - needs verification**. The rules page points to the generic "Sigma Log Sources" guidance.
- **Integration categories** (this is `wazuh.integration.category`, not `logsource.category`): `access-management`, `applications`, `cloud-services`, `network-activity`, `security`, `system-activity`, `other`, `unclassified` ([how WCS works](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wcs-works.html)).
- **Consequence for us:** a converted rule needs an *integration* to belong to. Can a custom-integration rule match events decoded by a *standard* integration (such as `linux` or `windows`)? **UNKNOWN - needs verification**. A detector is created with indices + a space + one integration ([detectors page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detectors.html)).

---

## 4. Wazuh Common Schema (WCS)

### Where the schema is published

- "WCS derives from the Elastic Common Schema (ECS) 9.1.0" ([how WCS works](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wcs-works.html)).
- "The modules are in the wcs folder of the wazuh-indexer-plugins repository". Each module has `docs/fields.csv` and, for stateless modules, `docs/wcs_flat.yml` (same page).
- Event fields used by rules: [`wcs/stateless/events/main/docs/fields.csv` at tag `v5.0.0-rc2`](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0-rc2/wcs/stateless/events/main/docs/fields.csv).
  - 2362 fields.
  - Columns: `ECS_Version, Indexed, Field_Set, Field, Type, Level, Normalization, Example, Description`.
  - Counted by us on 2026-12-11.
- The same tables are on the doc site ([field reference](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference.html)):
  - [Other field sets A–M](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference/other-field-sets-a-m.html)
  - [Other field sets N–Z](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference/other-field-sets-n-z.html)
  - [process field set](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference/process-field-set.html)
  - [wazuh field set](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference/wazuh-field-set.html)
- **Unknown fields are rejected:** "The Wazuh indexer rejects a document that contains a field outside the schema" ([how WCS works](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wcs-works.html)). Rules with unknown detection fields are also rejected (section 2).
- **Keyword fields match the whole value:** "Most text fields are of type keyword. A query on a keyword field matches the whole value" (same page).

### 4.x field → WCS field

**There is no official 4.x → 5.x field mapping.** None of these 4.x names (`srcip`, `dstip`, `srcport`, `dstport`, `srcuser`, `dstuser`, `program_name`, `extra_data`, `full_log`, `win.eventdata`, `win.system`) appears on any 5.0-rc page we read. The [migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html) only says: "Map each custom Wazuh 4.x decoder field to a WCS field, or drop it."

The table below lists **candidates**: WCS fields that exist in [fields.csv](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0-rc2/wcs/stateless/events/main/docs/fields.csv) and whose official description fits the 4.x field (4.x meaning from the [4.x rules page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)). Whether the standard 5.x decoders actually put the value there is **UNKNOWN - needs verification for every row**. Check each one with Log test (section 7).

| 4.x field | Candidate WCS field | WCS description (from fields.csv / field-set pages) | Notes |
|---|---|---|---|
| `srcip` | `source.ip` | "IP address of the source." | |
| `dstip` | `destination.ip` | "IP address of the destination." | |
| `srcport` | `source.port` | "Port of the source." | |
| `dstport` | `destination.port` | "Port of the destination." | |
| `srcuser` | `source.user.name` or `user.name` | "Short name or login of the user." | ambiguous: **UNKNOWN** |
| `dstuser` | `destination.user.name` or `user.target.name` | "Short name or login of the user." | ambiguous: **UNKNOWN** |
| `user` | `user.name` | "Short name or login of the user." | `user.name` is a key field ([key WCS fields](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/key-wcs-fields.html)) |
| `url` | `url.original` or `url.full` | "Unmodified original url as seen in the event source." / "Full unparsed URL." | `url.full` is a key field |
| `program_name` | `log.syslog.appname` or `process.name` | "The device or application that originated the Syslog message." / "Process name." | ambiguous: **UNKNOWN** |
| `hostname` | `host.hostname` | "Hostname of the host." | `host.*` "hold what the log reports" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)) |
| `protocol` | `network.transport` or `network.protocol` | "Protocol Name corresponding to the field iana_number." / "Application protocol name." | ambiguous: **UNKNOWN** |
| `action` | `event.action` | "The action captured by the event." | |
| `status` | (none clear) | `event.outcome` is "restricted to the values that ECS allows" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)) | 4.x status is free text: **UNKNOWN** |
| `id` | `event.id` or `event.code` | "ID the source gave the event, when the log has one." / "Identification code for this event." | ambiguous: **UNKNOWN** |
| `extra_data` | (none) | | **UNKNOWN - needs verification** |
| `location` | `wazuh.protocol.location` | "Where the Wazuh agent collected the event" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)) | |
| `full_log` / raw log | `event.original` (not indexed) or `message` | see section 5 | |
| `win.system.eventID` | `event.code` | "such as a Windows event ID in event.code" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)) | closest to an official statement |
| `win.eventdata.image` | `process.executable` | "Absolute path to the process executable." | |
| `win.eventdata.commandLine` | `process.command_line` | "Full command line that started the process." | |
| `win.eventdata.parentImage` | `process.parent.executable` | "Absolute path to the process executable." | |
| `win.eventdata.targetUserName` | `user.target.name` | "Short name or login of the user." | |
| other `win.eventdata.*` | **UNKNOWN - needs verification** | | WCS has **no** `winlog.*` or `win.*` field and no Windows-specific field set (0 such rows in fields.csv) |

---

## 5. `<match>` and `<regex>` in Wazuh 5

### What they do in 4.x

Source: [4.x rules page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html).

- `<match>` default `type` is `osmatch`. Also allowed: `osregex`, `pcre2`.
- `<regex>` default `type` is `osregex`.
- **If `<match>` or `<regex>` appears more than once in a rule:** "The resulting value is their concatenation." They are not combined with AND.

### Regex syntax differences

Source: [4.x regex page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html).

- **osmatch (OS_Match)** "only supports simple string matching". Special characters: `^`, `$`, `|` (or) and `!` (negate).
- **osregex (OS_Regex)** is **not** PCRE:
  - `\w` = "A-Z, a-z, 0-9, '-', '@', '_' characters".
  - "`.` matches a literal dot, whereas `\.` matches any character".
  - "You cannot use alternation in a group".
  - `\s` "matches only an ASCII space".
- **XML handling:** "The Wazuh XML parser reads a `<` inside an element value as the start of a new element, and it doesn't decode XML entities." To match `<` in PCRE2, write `\x3C`.
- **Case sensitivity of osmatch/osregex:** not stated on these pages → **UNKNOWN - needs verification**.

### Options in Wazuh 5

- **Free-text search:** `keywords` "performs value-only searches across all event fields". Selections are "more precise and less likely to produce false positives" ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)).
- **The raw log is not searchable:** `event.original` is the raw log, and "It isn't indexed, so search the decoded fields instead" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)). "You can't search this field" ([key WCS fields](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/key-wcs-fields.html)).
  - Do `keywords` or a selection on `event.original` ever match? **UNKNOWN - needs verification.**
- **`message`:** holds "the free-text part of a syslog line", but "Not every decoder sets it" ([how Wazuh uses WCS](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)). The official rule example uses `message|contains:` ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)).
- **Regex:** `field|re: <PCRE>` ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html)).
  - osmatch and osregex patterns must be **translated** to PCRE first (see the differences above).
  - Exact PCRE dialect (PCRE2? Java regex inside OpenSearch?): **UNKNOWN - needs verification**.
- **Negation:** 4.x `negate="yes"` maps naturally to a separate selection plus `and not` in the condition ([rules page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/rules.html), "not" operator). That this is semantically identical: **UNKNOWN - needs verification**.

---

## 6. Correlation (frequency / timeframe)

- "Wazuh 5.x doesn't support frequency rules, such as the Wazuh 4.x rule 5712 for SSH brute force." ([migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html))
- **No `if_sid`:** "Wazuh 5.x rules also have no if_sid, so an event produces a finding for every rule it matches." (same page)
- **Official alternative:** "To alert on repeated events, create an Alerting monitor that counts the findings." (same page)
  - "Wazuh rules evaluate each event on its own." The documented example is a "per bucket monitor" on `wazuh-findings-v5-*` that groups by `source.ip` over 10 minutes ([detection workflow, "Correlate findings across events"](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detection-workflow.html)).
  - The monitor API is `/_plugins/_alerting/monitors` (in the [indexer API reference](https://documentation.wazuh.com/5.0-rc/user-manual/indexer-api/reference.html)).
- **Sigma correlation rules** (`event_count`, `value_count`, `temporal`): not mentioned on any Wazuh page we read → **not documented as supported**. Exact status: **UNKNOWN - needs verification**.
- **Security Analytics "correlation rules":** the indexer API also has `/_plugins/_security_analytics/correlation/rules`.
  - Description: "links findings across two or more indices/categories that occur within a shared time window" ([security_analytics_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/security_analytics_api.yml)).
  - The example body has `correlate` (index + query) and `time_window`, and no count threshold.
  - So it is **not** the same as 4.x `frequency` (N events of one rule). Using it for `same_source_ip`-style logic: **UNKNOWN - needs verification**.

---

## 7. Loading and testing rules in 5.x

### Spaces

- Four spaces: Standard, Draft, Test, Custom ([Content Manager](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/modules/content-manager.html)).
- "you create and edit content only in the draft space". Test and Custom are read-only.
- Promotion goes draft → test → custom ([space page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/space.html)).

### UI workflow

Source: [detection workflow](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detection-workflow.html).

1. Create an integration.
2. Create decoders.
3. Set the root decoder.
4. Create the rule: "Ruleset Management > Detection > Rules > Actions > Create", then "YAML Editor".
5. Promote draft → test.
6. Validate with Log test: "Ruleset Management > Log test", select the Test space and the integration ("Without it, Log test skips detection").
7. Promote test → custom.
8. Create a detector. The default schedule is "every 1 minute" ([detectors page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detectors.html)).

### Limits

Source: [Content Manager](https://documentation.wazuh.com/5.0-rc/user-manual/wazuh-indexer/modules/content-manager.html).

- `max_rules`: 200 user rules in Draft (default).
- `plugins.security_analytics.max_rules_per_detector`: 50 rules per detector (default).
- Requests over a limit get `400 Bad Request`.

### REST API

The indexer API spec: [content_manager_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/content_manager_api.yml), listed in the [indexer API reference](https://documentation.wazuh.com/5.0-rc/user-manual/indexer-api/reference.html).

- **Rules:**
  - `POST /_plugins/_content_manager/rules`: create in the draft space.
  - `PUT` and `DELETE /_plugins/_content_manager/rules/{id}`: update and delete.
  - The body is **JSON** (`application/json`) `{ "integration": <uuid>, "resource": {…rule…} }`.
  - "The rule is validated against the Wazuh engine before being stored."
- **Logtest:**
  - `POST /_plugins/_content_manager/logtest`
  - `POST /_plugins/_content_manager/logtest/normalization`
  - `POST /_plugins/_content_manager/logtest/detection`: "Evaluates an already-normalized event against the Sigma rules of a given integration". The integration must be in `test`, `standard` or `custom`.
- **Promotion:** `GET` (preview) and `POST /_plugins/_content_manager/promote`.
- **Validate:** `POST /_plugins/_security_analytics/rules/validate` only checks whether *existing* rules' fields exist in an index's mappings ([security_analytics_api.yml](https://documentation.wazuh.com/5.0-rc/_static/indexer-api-spec/security_analytics_api.yml)).

### Bulk import

- No bulk-import endpoint is documented. **UNKNOWN - needs verification.**

### Offline validation

- No official CLI, offline validator, or JSON Schema for rule files was found:
  - none on the doc pages above;
  - none among the file names at [wazuh-indexer-plugins v5.0.0-rc2](https://github.com/wazuh/wazuh-indexer-plugins/tree/v5.0.0-rc2). Only index mapping and template files mention rules.
- → **UNKNOWN - needs verification.** What we *can* do offline: check field names against [fields.csv](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0-rc2/wcs/stateless/events/main/docs/fields.csv) and check the required keys and allowed values from section 1.

---

## Open questions (all UNKNOWN - need verification on a live 5.0 install)

1. Which source the server enforces when the rules page and the API schema disagree (`id`, `mitre` shape, `logsource.service`, `tags`, `falsepositives`, `author`).
2. Official mapping of 4.x fields to WCS fields, especially the ambiguous rows and the `win.eventdata.*` fields.
3. Whether `keywords` or `event.original` can match the raw log text (the 4.x `<match>` use case).
4. Case sensitivity and wildcard rules for plain values and `contains`. The PCRE dialect for `re`.
5. Support for `1 of` / `all of` conditions and for Sigma correlation rules.
6. Whether a custom-integration rule can run on events from a standard integration (`linux`, `windows`).
7. A level mapping from 4.x 0–15 to `informational`…`critical` (no official mapping; we must decide and document our own).
8. Differences between the 5.0-beta and 5.0-rc docs (beta URLs now redirect to rc).

---

## 8. Wazuh 4.x pattern syntax (exact rules for the translator)

Source for everything in this section, unless another link is given: the [4.x regex page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html) (read in full on 2026-12-11). Default `type` per tag: [4.x rules page](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) (`<match>` osmatch, `<regex>` and `<field>` osregex, most other tags osmatch).

### 8.1 OS_Regex (`type="osregex"`)

Character classes (table "Supported expressions"):

| Expression | Exact meaning on the page | Our PCRE translation |
|---|---|---|
| `\w` | "A-Z, a-z, 0-9, '-', '@', '_' characters" | `[A-Za-z0-9@_-]` |
| `\d` | "0-9 character" | `[0-9]` |
| `\s` | "Spaces" — Limitations: "matches only an ASCII space (32), not other whitespace like tab" | `[ ]` |
| `\t` | "Tabs" | `\t` |
| `\p` | `()*+,-.:;<=>?[]!"'#$%&\|{}` | `[()*+,\-.:;<=>?\[\]!"'#$%&\|{}]` (exactly these, no `/`, `\`, `@`, `_`, `^`, `` ` ``, `~`) |
| `\W` `\D` `\S` | "Anything not \w / \d / \s" | `[^A-Za-z0-9@_-]`, `[^0-9]`, `[^ ]` |
| `\.` | "Anything" | `[\s\S]` (any character) |

- **`.` vs `\.`:** "`.` matches a literal dot, whereas `\.` matches any character" — the opposite of PCRE.
- **Quantifiers:** only `+` ("one or more") and `*` ("zero or more"). "The * and + modifiers can only be applied to backslash expressions, not bare characters (e.g. \d+ is supported, 0+ is not)". No `?`, `{n,m}`.
- **Anchors and alternation:** `^` "beginning of the text", `$` "end of the text", `|` "logical or between multiple patterns".
- **Groups:** `(` `)` exist (they are in the escaping table), but "You cannot use alternation in a group, e.g. (foo|bar) is not permitted".
- **Escaping:** "To utilize the following characters they must be escaped with: \" → `\$` `\(` `\)` `\\` `\|` `\<`.
- **Backtracking:** "Complex backtracking is not supported, e.g. \p*\d*\s*\w*: does not match a single colon, because \p* consumes the colon".
- **No literal `^`, `*`, `+`:** "there is no syntax to match a literal caret, asterisk or plus (although \p will match asterisk or plus, along with some other characters)".

Derived readings (follow from the tables, not stated in words). Both are now **verified** (section 8.4):

- Characters that are not in any table and not in the escaping list (for example `?` `[` `]` `{` `}` `!` `/` `-` `#` and letters) are ordinary literal characters.
- A pattern without `^` can match anywhere in the text (because `^` is the operator that ties it to the beginning).

### 8.2 OS_Match / sregex (`type="osmatch"`)

- "only supports simple string matching and the following special characters": `^` (beginning of the text), `$` (end of the text), `|` ("logic: or, between multiple patterns"), `!` ("To negate the expression").
- Every other character is matched literally. The page lists **no escape character** for osmatch.

### 8.3 PCRE2 (`type="pcre2"`)

- Full PCRE2 syntax, see the page's tables (`.`, `\d`, `\h`, `\s`, `\w`, escapes `\xhh`, `\x{hh..}`, greedy/possessive/lazy quantifiers, `(?i)`).
- **Case:** "By default, PCRE2 is case-sensitive. Use (?i) for case-insensitive matching."
- The page's `\s` row says "equal to [\t\r\n\f]" (no space listed). We pass PCRE2 values through unchanged, so this does not affect the translator.
- **XML:** "The Wazuh XML parser reads a < inside an element value as the start of a new element, and it doesn't decode XML entities." Use `\x3C` / `\x3E`.

### 8.4 Verified on Wazuh 4.14.11 (2026-12-11)

How: `tools/logtest_oracle.py` (dev-only) wrote one test rule at a time to a lab manager (Wazuh v4.14.11, rc2) and sent strings through the logtest socket, which is what `/var/ossec/bin/wazuh-logtest` uses (`framework/scripts/wazuh_logtest.py` → `LOGTEST_SOCKET`). A result counts only if logtest's rule trace shows our rule was tried and `full_log` equals the string we sent; otherwise it is "inconclusive". The manager was never restarted and the rules file was removed afterwards. 11 control experiments (documented behaviour: `.` literal, `\.` any, `\w` with `- @ _`, `\s` space only, `\p` set, unanchored search, tabs reach the log) all matched the docs first. Raw results: `tests/fixtures/oracle_wazuh_4.14.11.json` (61 experiments, 211 strings); `tests/test_patterns.py` replays them against the translator.

| # | Question | Result on 4.14.11 | Evidence (pattern: string → result) | Translator |
|---|---|---|---|---|
| 1 | Case sensitivity of osmatch / OS_Regex | **Case-insensitive**, in `<match>`, `<regex>` and `<field>` (osmatch and osregex) | `Failed`: `failed`, `FAILED`, `xfAiLeDx` → match | not blocking; `case_insensitive` is set when the pattern has a letter (`re\|i` for regexes) |
| 2 | `+` / `*` after something that is not a backslash class | `+` after a bare character or after `)` is a **literal `+`**. `*` after `\(` is a **quantifier** | `0+`: `0`, `00` → no, `0+` → match. `(1)+`: `1+` → match, `1`, `11`, `(1)+` → no. `\(*`: `x` → match | `+` after a bare character or `)` → `\+`. Everything else still blocks (not used in the default ruleset) |
| 3 | `^` not at the start / `$` not at the end of an alternative | **Literal** characters (osmatch and osregex) | `1^2`: `1^2` → match, `12`, `^` → no. `1$2`: `1$2` → match, `12` → no | translated as `\^` / `\$` |
| 4 | Backtracking | **Differs from PCRE** when a repeated class can also match what follows; no simple rule | `\d+\s*\d`: `12` → **no** (PCRE: yes). `\p*\d*\s*\w*:`: `:`, `::` → no (PCRE: yes). `\d+\.\d+`: `12` → **match** (PCRE: no). `\w+@x`: `a@@x` → no (PCRE: yes). But `\d+\d`, `\w+\w`, `'\S+'`, `\.+ x$`, `\.* x` agree with PCRE | still blocks overlapping cases ("differs from PCRE here") |
| 5 | Alternation inside a group; nested groups | **Rejected**: "ERROR: (5107): Syntax error on tag 'regex'", the logtest session fails to load | `(1\|2)`, `((1))` | blocks ("Wazuh 4.14.11 rejects the rule") |
| 6 | Backslash escapes not in the tables (OS_Regex); backslash in osmatch | OS_Regex `\-`, `\x3C`, `\/` are **rejected** (same syntax error). In osmatch a backslash is a **literal** character | osmatch `1\\|2`: `1\\|2`, `2` → match, `1` → no (alternatives `1\` and `2`). osmatch `\S+`: `\S+` → match, `abc` → no | OS_Regex: blocks. osmatch: literal |
| 7 | `!` in osmatch | **Only a leading `!` negates the whole pattern**; any other `!` is literal, also at the start of a later alternative | `!12`: `34` → match, `12`, `!12` → no. `1!2`: `1!2` → match. `12\|!34`: `12`, `!34` → match, `34` → no | leading `!` + plain text → negate. `!` with `^ $ \|` after it, or together with `negate="yes"`: still blocks (not tested) |
| 8 | Empty pattern / empty alternative | **Matches every value** (osmatch and osregex) | `''`: `x`, `1`, `-` → match. `1\|\|2`, `1\|`: `3`, `x` → match | still blocks: an always-true condition needs a converter decision |
| 9 | Spaces next to `\|` and at the edges of the value | **Kept** (not trimmed) | `1\| 2`: `x 2` → match, `x2`, `2` → no. `<match> 2</match>`: `x2` → no. `1 ` : `1x` → no | not blocking. **Parser fixed**: it no longer strips pattern values (202 values in the default ruleset have edge spaces) |
| 10 | `<action>` with no `type` | **Exact, case-sensitive string**: no anchors, no regex | `^Fail`: `^Fail` → match, `Fail`, `Failed` → no. `Fail`: `fail`, `xFailx` → no | type `string` → regex `^<escaped>$` (case-sensitive) |
| 11 | `negate="yes"` on a field the event does not have | **Does not match** (the field must exist) | `<field name="wm_absent" negate="yes">^1$</field>`, field absent: no match. Present with `2`: match | pattern unchanged; the converter must add `field\|exists: true` to the negated selection |
| – | Derived reading: `? [ ] { } !` are plain characters in OS_Regex | **Literal** | `?[1]{2}!`: `x?[1]{2}!y` → match, `?11!` → no. `^1{2}$`: `11` → no | unchanged (already literal) |

Notes on the results:

- Item 2 contradicts the 4.x regex page's limitation "there is no syntax to match a literal caret, asterisk or plus": in practice `0+` and `1^2` match a literal `+` and `^`.
- Item 4: OS_Regex's real algorithm is unknown; we only know it is *not* PCRE backtracking. Patterns where a repeated class cannot overlap with what follows are safe either way.

### 8.5 Still UNKNOWN - verify with wazuh-logtest

Every item below still makes the translator return a **blocking** item.

1. `*` after a bare character or after `)`, `+` after an escaped character (`\(+`), `+`/`*` at the start of an alternative or right after `^`.
2. The exact OS_Regex matching algorithm when a repeated class overlaps with what follows (item 4 above).
3. A leading `!` in osmatch followed by `^`, `$` or `|`, and a leading `!` together with `negate="yes"`.
4. A lone backslash at the end of an OS_Regex value; an empty `pcre2` value.
5. Tabs or newlines at the edges of a pattern value, and spaces at the edges of `srcip` / `dstip` / `decoded_as` / `category` (not tested; none in the default ruleset).

Wazuh 5 side (already UNKNOWN in section 2; the translator does not block on them, they apply to every rule): case sensitivity of plain values / `contains`, whether `*` `?` `\` are wildcards/escapes in plain values (so we never put them in a modifier value), and the exact regex dialect of `re`.
