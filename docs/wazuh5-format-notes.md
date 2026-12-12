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
- Case sensitivity of a plain value or of `contains`: **UNKNOWN - needs verification**. The `re|i` flag suggests `re` is case-sensitive by default, but this is not stated. **Update (section 9):** the official docs source at tag v5.0.0-rc3 says "rule string comparison is case-sensitive"; `contains` and `re` are still not stated separately.
- Wildcards (`*`, `?`) written inside a plain value: **UNKNOWN - needs verification**. (Section 9: an official rule uses `file.path: '*'` as "has a path", so `*` is at least a wildcard there.)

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

**Update: section 9 has an official 4.x → 5.x field table and official decoder examples; they replace the matching rows below.** Original finding: **there is no official 4.x → 5.x field mapping.** None of these 4.x names (`srcip`, `dstip`, `srcport`, `dstport`, `srcuser`, `dstuser`, `program_name`, `extra_data`, `full_log`, `win.eventdata`, `win.system`) appears on any 5.0-rc page we read. The [migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html) only says: "Map each custom Wazuh 4.x decoder field to a WCS field, or drop it."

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

- **Custom XML rules are not migrated:** "You can't migrate custom Wazuh 4.x rules and decoders in XML format to Wazuh 5.x. Recreate the required detection content using the Wazuh 5.x content management." ([migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/transition-plan.html), read 2026-12-12)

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
6. Whether a custom-integration rule can run on events from a standard integration (`linux`, `windows`). **Answered in section 9: yes** (official examples), with `wazuh.integration.name` in the detection to pick the source.
7. A level mapping from 4.x 0–15 to `informational`…`critical`. **Answered in section 9:** the dashboard migration page gives an official mapping (1-3, 4-6, 7-9, 10-13, 14-16).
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

---

## 9. Official 4.x → 5.x evidence: fields, Windows events, integrations (2026-12-11)

Research date: 2026-12-11. Goal: grow `data/field_map.yaml` with only what an official source shows, and add `data/product_map.yaml`.

### 9.1 Where Wazuh 5 publishes its content (and licences)

| Source | What it holds | Licence | How we used it |
|---|---|---|---|
| Wazuh CTI feed (Content Manager) | The standard integrations, decoders, rules and KVDBs. "The Wazuh Indexer is responsible for downloading and hosting this content from the CTI feed" (engine README at [wazuh/wazuh v5.0.0-rc3](https://github.com/wazuh/wazuh/blob/v5.0.0-rc3/docs/ref/modules/engine/README.md)); the [CTI page](https://documentation.wazuh.com/5.0-rc/wazuh-cti/how-it-works.html) names the indices `wazuh-threatintel-integrations` / `wazuh-threatintel-decoders` | not stated | **Not publicly browsable**: no feed URL or repository is published; it is only visible inside an installed indexer (Ruleset management). Not read. |
| [wazuh/wazuh](https://github.com/wazuh/wazuh) at `v5.0.0-rc3` | Engine code; `src/engine/ruleset/` has only schemas and outputs, **no decoders** | GPLv2 | Checked the file tree only |
| [wazuh/integrations](https://github.com/wazuh/integrations) | Community-contributed 4.x XML (and a few 5.0-beta) integrations; README: "primarily community-contributed … provided as is" | AGPL-3.0 | **Not official** standard content: not used |
| [wazuh/wazuh-ruleset](https://github.com/wazuh/wazuh-ruleset) | Archived; branch `5.0-dev` last changed 2020 | none set | Outdated: not used |
| 5.0-rc documentation ([site](https://documentation.wazuh.com/5.0-rc/) and source [wazuh/wazuh-documentation @ v5.0.0-rc3](https://github.com/wazuh/wazuh-documentation/tree/v5.0.0-rc3)) | Migration table, decoder examples, integration names | GPLv2 (README "License") | **Main source**: cited only, nothing copied into the repo |
| [WCS fields.csv](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.0-rc3/wcs/stateless/events/main/docs/fields.csv) | WCS field names (2378 rows at rc3, 2362 at rc2) | AGPL-3.0 | Every field we map exists in both versions (checked with `missing_wcs_fields`) |

The live 5.0-rc site is **older** than the docs tag `v5.0.0-rc3`: some pages exist only in the tag (for example the vulnerable-driver guide, and the `o365` name). Rows below say which one they come from.

### 9.2 The official 4.x → 5.x field table

Source: [dashboard migration page](https://documentation.wazuh.com/5.0-rc/migration-to-5x/wazuh-dashboard.html#update-the-field-references), section "Update the field references" (live site). It is written for dashboards, but it states the field equivalences:

| 4.x field | 5.x field | What changed in our field map |
|---|---|---|
| `data.srcip` / `data.dstip` | `source.ip` / `destination.ip` | confirmed |
| `data.srcuser` | `user.name` | `srcuser` was ambiguous → now `user.name` |
| `predecoder.program_name` | `process.name` | `program_name` was ambiguous → now `process.name` (see 9.6: the converter still treats `<program_name>` as a decoder tag) |
| `predecoder.hostname` | `observer.hostname` | `hostname` was `host.hostname` → now `observer.hostname` |
| `location` | `wazuh.protocol.location` | confirmed |
| `full_log` | `event.original`, "This field isn't searchable or aggregatable" | `full_log` was ambiguous → now `none` (a rule cannot use it) |
| `rule.groups` | `wazuh.integration.name`: "the integration that generated the event. A Wazuh 4.x rule group … isn't an integration" | basis for the `integration` row (9.4) |
| `rule.level` | `wazuh.rule.level`: "levels 1 to 3 map to informational, 4 to 6 to low, 7 to 9 to medium, 10 to 13 to high, and 14 to 16 to critical" | **`data/level_map.yaml` now follows this**; our old proposal had 13 = critical |

The same page warns: "Fields under `data.*` depend on the decoder. Check the WCS field that the Wazuh 5.x decoder writes."

### 9.3 Windows events in Wazuh 5

What official pages show:

- **One integration for all Windows event channels.** Defender events are decoded by `decoder/core-wazuh-message/0` → `decoder/windows-event/0` → `decoder/windows-defender/0` and get `wazuh.integration.name: windows`, category `system-activity` ([log data analysis](https://documentation.wazuh.com/5.0-rc/user-manual/capabilities/log-data-collection/log-data-analysis.html), "Normalization, decoding, and enrichment"). Sysmon events also go to `windows`: the [PowerShell use case](https://documentation.wazuh.com/5.0-rc/user-manual/capabilities/malware-detection/use-cases/powershell-malware-activity.html) filters Sysmon findings with `wazuh.integration.name: windows`, and the [vulnerable-driver guide](https://github.com/wazuh/wazuh-documentation/blob/v5.0.0-rc3/source/proof-of-concept-guide/detect-vulnerable-driver-loading.rst) (tag only) names `decoder/windows-sysmon/0` "of the standard windows integration". There is **no separate Sysmon integration**; Sysmon is `event.dataset: sysmon` and Defender is `event.dataset: defender`.
- **The Defender example (EventID 1117), raw XML → WCS:** `EventID` → `event.code` ("1117"); `Computer` → `host.name`; EventData `Process Name` → `process.executable`; `Detection User` → `user.name`; `Path` → `file.path` (with the `file:_` prefix removed); `Threat Name` → `threat.software.name`; `Level` 4 → `event.severity` 4 and `log.level` "information". The decoder also sets values that are not in the log: `event.action` "malware-quarantined", `event.category` ["malware"], `event.dataset` "defender".
- **The Sysmon Event ID 6 table** (vulnerable-driver guide, tag only, lines 30-43): `ImageLoaded` → `file.path` (+ name, directory, extension); `Hashes` → `file.hash.sha256` / `sha1` / `md5` "one for each algorithm" + `related.hash`; `Signed` → `file.code_signature.valid`; `Signature` → `file.code_signature.subject_name`; `SignatureStatus` → `file.code_signature.status`. The decoder sets `event.action: driver-loaded`.
- **Not shown anywhere:** where the provider name and the channel name go (no `event.provider` value in any Windows example; the Log test example has `wazuh.protocol.location: "-"`, while an official rule filters on `wazuh.protocol.location: EventChannel`). Nothing on Sysmon Event ID 1 fields (`Image`, `CommandLine`, `ParentImage`, `Hashes` of a process), Security-log fields (`TargetUserName`, `LogonType`, `TargetSid`), `scriptBlockText`, `errorCode` or `originalFileName`.

So for our rows (all in `data/field_map.yaml`):

| 4.x field | Result | Evidence |
|---|---|---|
| `win.system.eventID` | `event.code` | Defender example + WCS page |
| `win.system.computer` | `host.name` (new) | Defender example |
| `win.eventdata.processName` | `process.executable` (new) | Defender example |
| `win.eventdata.detectionUser` | `user.name` (new) | Defender example |
| `win.eventdata.imageLoaded`, `signed`, `signature`, `signatureStatus` | `file.path`, `file.code_signature.valid` / `subject_name` / `status` (new) | Sysmon Event ID 6 table |
| `win.eventdata.hashes` | `none` | 5.x splits it into one field per algorithm, so a 4.x pattern on the whole `SHA256=…` string has no single target |
| `win.system.providerName` | `none` | not shown; the closest thing (`event.dataset`) holds a different value (`sysmon`, `defender`) |
| `win.system.channel` | `none` | not shown |
| `win.system.severityValue` | `none` | only Level 4 → `log.level: information` is shown; `AUDIT_FAILURE`, `WARNING`, `ERROR` are not |
| `win.eventdata.image`, `commandLine`, `parentImage`, `targetUserName` | unchanged: candidates from the WCS descriptions only | no official Windows example for these fields |

### 9.4 The 4.x `integration` field and `logsource.product`

- `logsource.product` "does not directly affect detection matching" (rules page, section 3). It is the **title of the integration the rule is stored in** and "decides which detector evaluates the rule".
- Official examples put a custom rule for standard-integration events in a **custom** integration:
  - Same title as the source: "The events come from the built-in `system-auth` integration, so create the rule in a custom integration titled `system-auth`" ([findings fields](https://documentation.wazuh.com/5.0-rc/user-manual/reference/wazuh-common-schema/wcs-field-reference/findings-fields.html)). The same pattern appears for `wazuh-fim`, `wazuh-vd` and `wazuh-sca`.
  - Another title, with the source picked in the detection: the vulnerable-driver rule has `logsource.product: vulnerable_drivers` and `wazuh.integration.name: windows` in its selection (tag only). The standard Defender rule has `logsource.product: normalized-threats` and runs on events of the `windows` integration (log data analysis page).
- **Conclusion:** the 4.x `integration` condition is a *detection* condition. Its 5.x field is `wazuh.integration.name`. Moving it into `logsource.product` alone would drop the condition and make the rule match more events. We did **not** map it yet, because the values differ, so the converter would need a value translation (a logic change, not data):

| 4.x `integration` value | 5.x integration | Source |
|---|---|---|
| `aws` | `aws` | [AWS: enabling the integration](https://documentation.wazuh.com/5.0-rc/cloud-security/amazon/services/prerequisites/enabling-integration.html) |
| `gcp` | `gcp` | [GCP: enabling the integration](https://documentation.wazuh.com/5.0-rc/cloud-security/gcp/prerequisites/enabling-integration.html) |
| `github` | `github` | [GitHub monitoring](https://documentation.wazuh.com/5.0-rc/cloud-security/github/monitoring-github-activity.html) |
| `office365` | `o365` | [Office 365 page, tag v5.0.0-rc3](https://github.com/wazuh/wazuh-documentation/blob/v5.0.0-rc3/source/cloud-security/office365/monitoring-office365-activity.rst) (the live page does not have this text yet) |
| `ms-graph` | `azure` ("The Microsoft Graph decoders belong to the azure integration") | [MS Graph page](https://documentation.wazuh.com/5.0-rc/cloud-security/azure/monitoring-ms-graph.html) |
| `docker` | `docker` | [Docker PoC](https://documentation.wazuh.com/5.0-rc/proof-of-concept-guide/monitoring-docker.html) |
| `virustotal`, `maltiverse` | **UNKNOWN** | no 5.x page names an integration for them |

- 4.x `decoded_as` values with an official integration: `sshd` → `system-auth` (findings-fields page: "failed SSH logins that the `system-auth` integration decodes"), and `windows_eventchannel` → `windows` (9.3). The other 4.x values (`json`, `smtpd`, `bsd_kernel`, `windows-date-format`, …) have no official integration: **UNKNOWN**.
- **Assumption, stated:** the docs use the same word for an integration's title in the Integrations table ("Search for `clamav` … click the integration title") and for its `wazuh.integration.name` value. No page states in so many words that title = name.
- Watch out: "The standard space can have more than one similarly named integration, such as `windows` and `windows-rules`" ([detectors page](https://documentation.wazuh.com/5.0-rc/user-manual/data-analysis/detectors.html)).

### 9.5 Other facts from the same official examples

- **Case:** "Sysmon writes hashes in uppercase, and rule string comparison is case-sensitive" (vulnerable-driver guide, tag only). This supports our choice to emit `re|i` for 4.x patterns with letters, because 4.x `osmatch` / `osregex` are case-insensitive (8.4 item 1).
- **Official rules use** `tags`, `falsepositives`, `metadata.author`, `metadata.references`, a `compliance` block keyed by framework (`pci_dss: ["5.2.2"]`, `nist_800_53: ["SI-3"]`, `gdpr`, `hipaa`, `nis2`, `tsc`, `fedramp`), `event.category|contains`, and `file.path: '*'`. Their `mitre` block uses the rules-page shape with names. So the server accepts the rules-page format (discrepancy table, section 1).
- **Compliance ids:** the official rule uses PCI DSS `5.2.2` (v4.0 numbering). 4.x groups such as `pci_dss_10.2.4` use v3.2.1 numbers, so a direct copy is not safe; it stays a TODO.

### 9.6 What we changed, and what is still open

- `data/field_map.yaml`:
  - 4 rows corrected: `srcuser`, `program_name`, `hostname`, `full_log`.
  - 12 rows added: `integration`, 4 `win.system.*`, 7 `win.eventdata.*`.
  - Sources updated on the confirmed rows.
  - The format is unchanged; the `reason` says "Official table" or "Official example".
- `data/level_map.yaml`: now the official mapping.
- `data/product_map.yaml`: new. It is used only with `convert --auto-product`, which sets `logsource.product` when every `decoded_as` of a rule maps to one title. The rule keeps a TODO, because `logsource.product` does not filter events.
- **Logic changes, done 2026-12-12** (`wazuh.integration.name` is in the official WCS `fields.csv`, v5.0.0-rc2 and rc3: "Name of the integration whose decoder matched the event"):
  1. `<program_name>` is now the field `process.name` (through `field_map.yaml`), not a decoder tag.
  2. `<field name="integration">` values are translated through `product_map.yaml` into `wazuh.integration.name` (exact value; a leading `^` / trailing `$` is ignored). An unknown value (`virustotal`, `maltiverse`) is left out with a todo.
  3. When every path of a rule has a `decoded_as` and all of them map to one title, every selection gets `wazuh.integration.name: <title>`, as in the official vulnerable-driver rule. `--auto-product` then also sets `logsource.product`. Caveat: an integration such as `system-auth` may decode more programs than the 4.x `sshd` decoder; a path with nothing but `decoded_as` gets a todo.
- **Open (no official source yet):**
  - Provider and channel fields.
  - `severityValue` beyond `information`.
  - Sysmon Event ID 1 and Security-log fields.
  - `virustotal` and `maltiverse`.
  - Whether integration title = `wazuh.integration.name`.
  - Case rules for `contains` and `re`.
  - The CTI decoders themselves. Only an installed 5.0 indexer shows them, so the next real step is Log test on a 5.0 lab install.
