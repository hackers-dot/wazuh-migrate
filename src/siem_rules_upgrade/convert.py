"""Convert Wazuh 4.x rules into Wazuh 5 Sigma-format rules (dicts ready to dump as YAML).

Facts used here come from docs/wazuh5-format-notes.md: rule format (section 1), detection syntax
(section 2), logsource (section 3), WCS fields via data/field_map.yaml (section 4), free text
(section 5), no if_sid (section 6), and the verified 4.x pattern behaviour (section 8).

Each rule gets a status:
  converted      everything maps with verified or documented facts
  needs_review   YAML is written, but every item in `todo` needs a human
  not_converted  at least one item in `reasons`; no YAML
`notes` are for information only and never change the status.
"""

import json
import re
import uuid
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path

import yaml

from siem_rules_upgrade.fieldmap import FieldMapping
from siem_rules_upgrade.flatten import Flattened, Step
from siem_rules_upgrade.models import BLOCKING, Rule
from siem_rules_upgrade.patterns import BLOCKING as PATTERN_BLOCKING, Translation, escape_pcre, translate_condition

CONVERTED, NEEDS_REVIEW, NOT_CONVERTED = "converted", "needs_review", "not_converted"
WAZUH5_LEVELS = ("informational", "low", "medium", "high", "critical")  # rules page, "level"
NAMESPACE = uuid.UUID("6f1d3c2e-5b0a-4c47-9a63-2d7e8f0b1a54")  # fixed: ids never change between runs

LEVEL0 = "level 0 grouping rule; its conditions are already folded into child rules by flattening"
FREE_TEXT = ("free-text <{}> on the raw log: Wazuh 5 does not index event.original, so it cannot "
             "be searched (notes section 5)")
# <program_name> is NOT a decoder tag: the official 4.x -> 5.x table maps predecoder.program_name to
# the field process.name (https://documentation.wazuh.com/5.0-rc/migration-to-5x/wazuh-dashboard.html
# #update-the-field-references), so it goes through data/field_map.yaml like any other field.
DECODER_TAGS = {"decoded_as", "category"}
# The integration that decoded the event. In the official WCS fields.csv (wazuh-indexer-plugins
# v5.0.0-rc2 and rc3): "Name of the integration whose decoder matched the event". The official
# vulnerable-driver rule selects Windows events with it (notes section 9.4).
INTEGRATION = "wazuh.integration.name"
IP = re.compile(r"[0-9A-Fa-f:.]+(/[0-9]{1,3})?")
COMPLIANCE = re.compile(r"(gdpr|pci_dss|cmmc|nist_800_53|nist_800_171|hipaa|iso_27001|nis2|tsc|"
                        r"fedramp|gpg13|cis\w*?)_")
MODIFIER_TO_RE = {"contains": "{}", "startswith": "^{}", "endswith": "{}$", "exact": "^{}$"}
ID_NOTE = ("id: the rules page says id is required (Wazuh replaces it); the API create schema has "
           "no id (notes section 1, discrepancies). Followed the rules page")
MITRE_NOTE = ("mitre: the rules page uses tactic/technique/subtechnique objects with id and name "
              "arrays; the API schema uses a plain array (notes section 1, discrepancies). Followed "
              "the rules page")


@dataclass
class Context:
    """Settings shared by every rule of one conversion run."""

    field_map: dict[str, FieldMapping]
    level_map: dict[int, str | None]
    product: str | None = None  # metadata.title of the user's Wazuh 5 integration
    wcs_fields: set[str] | None = None
    product_map: dict | None = None  # data/product_map.yaml
    auto_product: bool = False  # --auto-product: logsource.product from integration_title()
    mitre: dict | None = None  # data/mitre_attack.json (MITRE ATT&CK, built by tools/update_mitre.py)


@dataclass
class Result:
    """The outcome for one rule."""

    rule: Rule
    status: str = CONVERTED
    reasons: list[str] = field(default_factory=list)  # blocking: no YAML
    todo: list[str] = field(default_factory=list)  # a human must act: needs_review
    notes: list[str] = field(default_factory=list)  # information only
    sigma: dict | None = None
    flat: Flattened | None = None  # for the HTML report: the conditions and where they came from

    def report_entry(self, yaml_file: str | None) -> dict:
        """The rule's entry in report.json."""
        return {"rule_id": self.rule.id, "source_file": Path(self.rule.source_file).name,
                "status": self.status, "yaml": yaml_file, "reasons": self.reasons,
                "todo": self.todo, "notes": self.notes}


def load_level_map(path: str | Path | None = None) -> dict[int, str | None]:
    """Load the 4.x -> Wazuh 5 level map (the bundled one by default). Raises ValueError if bad."""
    text = Path(path).read_text(encoding="utf-8") if path else (
        files("siem_rules_upgrade") / "data" / "level_map.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict) or set(data) != set(range(17)):
        raise ValueError("level map must have exactly the keys 0 to 16")
    bad = {k: v for k, v in data.items() if v is not None and v not in WAZUH5_LEVELS}
    if bad:
        raise ValueError(f"level map: values must be one of {WAZUH5_LEVELS} or null, got {bad}")
    return data


def load_product_map(path: str | Path | None = None) -> dict:
    """Load data/product_map.yaml: {"decoded_as"|"integration": {4.x value: entry}}. ValueError if bad."""
    text = Path(path).read_text(encoding="utf-8") if path else (
        files("siem_rules_upgrade") / "data" / "product_map.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict) or not set(data) <= {"decoded_as", "integration"}:
        raise ValueError("product map: top-level keys must be decoded_as and/or integration")
    for kind, rows in data.items():
        for value, e in (rows or {}).items():
            if not (isinstance(e, dict) and e.get("title") and str(e.get("source", "")).startswith("https://")):
                raise ValueError(f"product map {kind}.{value}: needs a title and an https source")
    return data


def integration_title(flat: Flattened, ctx: Context) -> str | None:
    """The one integration title of the rule, or None.

    Only when EVERY path has a decoded_as and every decoded_as maps (data/product_map.yaml) to the
    same title. A path without decoded_as could see events of any integration, so then None.
    """
    rows = (ctx.product_map or {}).get("decoded_as") or {}
    titles = set()
    for path in flat.paths:
        values = [s.condition.value for s in path.steps if s.condition.kind == "decoded_as"]
        if not values or any(v not in rows for v in values):
            return None
        titles |= {rows[v]["title"] for v in values}
    return titles.pop() if len(titles) == 1 else None


def load_mitre() -> dict:
    """The bundled MITRE ATT&CK lookup (data/mitre_attack.json): techniques, tactics, version."""
    return json.loads((files("siem_rules_upgrade") / "data" / "mitre_attack.json").read_text(encoding="utf-8"))


def rule_uuid(source_file: str, rule_id: int) -> str:
    """Deterministic UUID from the source file name (not its folder) and the rule id."""
    return str(uuid.uuid5(NAMESPACE, f"{Path(source_file).name}:{rule_id}"))


def convert_rule(flat: Flattened, ctx: Context) -> Result:
    """Convert one flattened rule into a Result (with result.sigma set unless not_converted)."""
    rule = flat.rule
    r = Result(rule, flat=flat)
    r.reasons += flat.errors + [u.reason for u in flat.unsupported if u.severity == BLOCKING]
    r.notes += [u.reason for u in flat.unsupported if u.severity != BLOCKING]
    level = ctx.level_map.get(rule.level)
    if rule.level == 0:
        r.reasons.insert(0, LEVEL0)
    elif level is None:
        r.reasons.append(f"level {rule.level} has no Wazuh 5 level in the level map")
    product = ctx.product or (integration_title(flat, ctx) if ctx.auto_product else None)
    detection, used_fields = build_detection(flat, ctx, r)
    sigma = {
        "id": rule_uuid(rule.source_file, rule.id),
        "status": "experimental",
        "level": level,
        "logsource": {"product": product or "TODO"},
        "metadata": {"title": rule.description.strip() or "TODO",
                     "description": f"Converted from Wazuh 4.x rule {rule.id} by siem-rules-upgrade"},
    }
    sigma.update(mitre_block(rule, r, ctx.mitre))
    sigma["detection"] = detection
    _review_metadata(rule, ctx, r, used_fields, product)
    r.reasons, r.todo, r.notes = (list(dict.fromkeys(x)) for x in (r.reasons, r.todo, r.notes))
    r.status = NOT_CONVERTED if r.reasons else NEEDS_REVIEW if r.todo else CONVERTED
    r.sigma = None if r.reasons else sigma
    return r


def _review_metadata(rule: Rule, ctx: Context, r: Result, used_fields: set[str],
                     product: str | None) -> None:
    """Add the todo items and notes that do not come from the conditions."""
    if not product:
        r.todo.append("logsource.product: set it to the metadata.title of your Wazuh 5 integration "
                      "(--product); it must match exactly (notes section 3)")
    if not rule.description.strip():
        r.todo.append("metadata.title: the 4.x rule has no description")
    elif "$(" in rule.description:
        r.todo.append("metadata.title: replace each $(field) with a {{ <WCS field> }} placeholder "
                      "(migration page)")
    if rule.options.get("noalert"):
        r.todo.append("4.x noalert: the rule matched without alerting; decide what it should do "
                      "(enabled: false means it is not evaluated at all)")
    compliance = [g for g in rule.groups if COMPLIANCE.match(g)]
    if compliance:
        r.todo.append("compliance groups not converted (no documented 4.x -> 5.x mapping): "
                      + ", ".join(compliance))
    other = [g for g in rule.groups if g not in compliance]
    if other:
        r.notes.append("4.x groups not converted: " + ", ".join(other))
    if rule.if_sid:
        r.notes.append("one event may now create two findings: Wazuh 5 has no if_sid and 'an event "
                       "produces a finding for every rule it matches' (migration page); former "
                       f"parents: {', '.join(map(str, rule.if_sid))}")
    r.notes.append(ID_NOTE)
    if ctx.wcs_fields is None:
        r.notes.append("WCS field names not checked against fields.csv (no --wcs-fields)")
    else:
        missing = sorted(f for f in used_fields if f not in ctx.wcs_fields)
        if missing:
            r.todo.append("WCS fields not in your fields.csv: " + ", ".join(missing))


def mitre_block(rule: Rule, r: Result, mitre: dict | None) -> dict:
    """The mitre block in the rules-page shape, with names and tactics from the bundled ATT&CK data.

    Tactics are every tactic ATT&CK lists for the rule's techniques. An id that is not in the data
    (revoked, deprecated or mistyped) keeps the name TODO and becomes a todo.
    """
    if not rule.mitre_ids:
        return {}
    known = (mitre or {}).get("techniques", {})
    tactic_names = (mitre or {}).get("tactics", {})
    version = f"ATT&CK {mitre['attack_version']}" if mitre else "the bundled ATT&CK data"
    ids = list(dict.fromkeys(rule.mitre_ids))
    unknown = [i for i in ids if i not in known]
    if unknown:
        r.todo.append(f"mitre: not in {version} (revoked, deprecated or mistyped; name written as "
                      f"TODO): {', '.join(unknown)}")
    if len(unknown) < len(ids):
        r.notes.append(f"mitre names and tactics from MITRE {version} (bundled, offline); tactics are "
                       "every tactic ATT&CK lists for these techniques")
    r.notes.append(MITRE_NOTE)
    techniques = sorted({i.split(".")[0] for i in ids})  # T1059.004 belongs to T1059
    subs = sorted(i for i in ids if "." in i)
    tactics = sorted({t for i in ids if i in known for t in known[i]["tactics"]})
    name = lambda i: known[i]["name"] if i in known else "TODO"  # noqa: E731
    return {"mitre": {"tactic": {"id": tactics, "name": [tactic_names[t] for t in tactics]},
                      "technique": {"id": techniques, "name": [name(i) for i in techniques]},
                      "subtechnique": {"id": subs, "name": [name(i) for i in subs]}}}


def build_detection(flat: Flattened, ctx: Context, r: Result) -> tuple[dict, set[str]]:
    """One selection per path (OR between paths); negated conditions become filters.

    Returns (detection, every WCS field used).
    """
    detection: dict = {}
    used: set[str] = set()
    parts = []
    title = integration_title(flat, ctx)
    if title:
        used.add(INTEGRATION)
        r.notes.append(f"decoded_as -> {INTEGRATION}: {title} in every selection, as in the official "
                       "vulnerable-driver rule (notes section 9.4); that integration may decode more "
                       "programs than the 4.x decoder did")
    for p, path in enumerate(flat.paths, 1):
        selections: list[dict] = [{}]
        filters: list[dict] = []
        reasons_before = len(r.reasons)
        for step in path.steps:
            if title and step.condition.kind == "decoded_as":
                continue  # replaced by INTEGRATION: title, added to every selection below
            item = condition_item(step, ctx, r)
            if item is None:
                continue
            key, value, wcs, negated = item
            used.add(wcs)
            if negated:
                filters.append({key: value})
                key, value = f"{wcs}|exists", True  # notes 8.4 item 11: the field must exist
            _put(selections, key, value)
        selections = [s for s in selections if s]
        if title:
            if not selections:
                r.todo.append(f"path {p}: only decoded_as selected these events; the rule now matches "
                              f"every event of the '{title}' integration")
            selections = [s if INTEGRATION in s else {INTEGRATION: title, **s} for s in selections] \
                or [{INTEGRATION: title}]
        names = _add_named(detection, f"selection_{p}", selections)
        filter_names = _add_named(detection, f"filter_{p}", filters)
        if not names:
            if len(r.reasons) == reasons_before:  # otherwise those reasons already explain it
                r.reasons.append(f"path {p}: no condition left to put in a selection")
            continue
        parts.append(" and ".join(names + [f"not {f}" for f in filter_names]))
    if parts:
        detection["condition"] = " or ".join(f"({x})" if len(parts) > 1 and " " in x else x for x in parts)
    return detection, used


def _put(selections: list[dict], key: str, value) -> None:
    """Add key: value to the first selection without that key (one Sigma key per selection)."""
    for selection in selections:
        if key not in selection:
            selection[key] = value
            return
    selections.append({key: value})


def _add_named(detection: dict, base: str, items: list[dict]) -> list[str]:
    """Store items as base, base_2, base_3 ... and return their names."""
    names = [base if i == 0 else f"{base}_{i + 1}" for i in range(len(items))]
    detection.update(zip(names, items))
    return names


def condition_item(step: Step, ctx: Context, r: Result) -> tuple[str, object, str, bool] | None:
    """(Sigma key, value, WCS field, negated) for one condition, or None if it adds nothing.

    Every problem is added to r (reasons, todo or notes).
    """
    c = step.condition
    label = f"[{step.rule_id}] <{c.kind}{' ' + c.name if c.name else ''}>"
    if c.kind in ("match", "regex"):
        r.reasons.append(f"{label} {c.value!r}: " + FREE_TEXT.format(c.kind))
        return None
    if c.kind == "field" and c.name == "integration":
        return _integration_item(c, label, ctx, r)
    known = ((ctx.product_map or {}).get("decoded_as") or {}).get(c.value) if c.kind == "decoded_as" else None
    if known:
        r.todo.append(f"{label} {c.value!r}: these events come from the standard '{known['title']}' "
                      f"integration ({known['source']}); logsource.product does not filter events, so "
                      "the rule now also sees other events of that index: check the detection is "
                      f"specific enough, or add wazuh.integration.name: {known['title']} (notes section 9)")
        return None
    if c.kind in DECODER_TAGS:
        r.todo.append(f"{label} {c.value!r}: no official Wazuh 5 integration title is known for it; "
                      "choose the integration (logsource.product) whose decoders produce these events "
                      "and check that it covers what this condition selected")
        return None
    wcs = _wcs_field(c.name if c.kind == "field" else c.kind, label, ctx, r)
    if wcs is None:
        return None
    item = _ip_item(c.value, c.attributes, wcs, label, r) if c.kind in ("srcip", "dstip") else \
        _pattern_item(c, wcs, label, r)
    if item and item[3] and c.kind != "field":
        r.todo.append(f"{label}: negate on a missing field is only verified for <field> (notes 8.4 "
                      "item 11); an exists check was added")
    return item


def _integration_item(c, label: str, ctx: Context, r: Result):
    """<field name="integration">: the 4.x value translated through data/product_map.yaml.

    The 5.x field is wazuh.integration.name (official table, rule.groups row), and the official
    examples use the 5.x integration names, which differ (office365 -> o365, ms-graph -> azure).
    An unknown value is left out with a todo, so the rule is needs_review, never silently wider.
    """
    rows = (ctx.product_map or {}).get("integration") or {}
    value = c.value.strip().removeprefix("^").removesuffix("$")
    known = rows.get(value)
    if not known:
        r.todo.append(f"{label} {c.value!r}: no official Wazuh 5 integration is known for this 4.x "
                      "integration value (data/product_map.yaml); the condition was left out, so the "
                      f"rule now sees events of every integration: add {INTEGRATION}: <name> yourself")
        return None
    r.notes.append(f"{label} {c.value!r} -> {INTEGRATION}: {known['title']} ({known['source']}); "
                   "4.x matched a pattern, 5.x compares the exact name")
    return INTEGRATION, known["title"], INTEGRATION, c.attributes.get("negate") == "yes"


def _pattern_item(c, wcs: str, label: str, r: Result):
    """A pattern condition through patterns.py; None (with reasons) if it blocks."""
    t = translate_condition(c.kind, c.attributes, c.value)
    if t.kind == PATTERN_BLOCKING:
        r.reasons += [f"{label} {c.value!r}: {b}" for b in t.blockers]
        return None
    suffix, value, todo = sigma_match(t)
    if todo:
        r.todo.append(f"{label} {c.value!r}: {todo}")
    return wcs + suffix, value, wcs, t.negate


def _wcs_field(name: str, label: str, ctx: Context, r: Result) -> str | None:
    """The WCS field for a 4.x field, only from field_map.yaml. None (with a reason) if there is none."""
    m = ctx.field_map.get(name)
    if m is None or m.confidence == "none":
        why = m.reason if m else "not in data/field_map.yaml"
        r.reasons.append(f"{label}: no WCS field for 4.x field '{name}' ({why})")
        return None
    if m.confidence == "ambiguous":
        r.todo.append(f"{label}: 4.x field '{name}' has several WCS candidates "
                      f"({', '.join(m.alternatives)}); written as {m.alternatives[0]}, choose one")
        return m.alternatives[0]
    r.notes.append(f"field {name} -> {m.wcs_field}: candidate mapping ({m.reason}); "
                   "verify with Log test (notes section 4)")
    return m.wcs_field


def _ip_item(value: str, attrs: dict, wcs: str, label: str, r: Result):
    """srcip/dstip: an exact IP (4.x rules page) or a CIDR network (Wazuh 5 'cidr' modifier)."""
    if not IP.fullmatch(value):
        r.reasons.append(f"{label} {value!r}: not a plain IP address or CIDR network")
        return None
    key = wcs + ("|cidr" if "/" in value else "")
    return key, value, wcs, attrs.get("negate") == "yes"


def sigma_match(t: Translation) -> tuple[str, object, str | None]:
    """(key suffix, value, todo or None) for a translated pattern.

    Wazuh 5 documents `re` and its `i` flag (rules page, modifiers), but not whether contains /
    startswith / plain values ignore case (notes section 2). So modifiers are used only when the
    value has no letter; otherwise the documented `re|i` keeps the 4.x case-insensitive meaning.
    """
    if t.modifier and not t.case_insensitive:
        suffix = "" if t.modifier == "exact" else "|" + t.modifier
        return suffix, t.values[0] if len(t.values) == 1 else list(t.values), None
    if t.modifier:
        return "|re|i", "|".join(MODIFIER_TO_RE[t.modifier].format(escape_pcre(v)) for v in t.values), None
    regex = t.values[0]
    if t.case_insensitive:
        return "|re|i", regex, None
    if regex.startswith("(?i)"):
        return "|re|i", regex[4:], None
    if re.search(r"[A-Za-z]", re.sub(r"\\.", "", regex)):
        return "|re", regex, ("case-sensitive regex with letters: the Wazuh 5 docs do not state that "
                              "`re` is case-sensitive by default (notes section 2)")
    return "|re", regex, None


def to_yaml(sigma: dict) -> str:
    """Dump a rule dict as YAML, keys in our order, deterministic."""
    return yaml.safe_dump(sigma, sort_keys=False, allow_unicode=True, default_flow_style=False, width=1000)


def write_output(results: list[Result], out: Path) -> None:
    """Write rule_<id>.yml for every rule with YAML, and report.json for all of them.

    A rule without YAML has its old rule_<id>.yml (from an earlier run) removed, so a stale
    file never looks current. Nothing else in `out` is touched.
    """
    out.mkdir(parents=True, exist_ok=True)
    report = []
    for r in results:
        path = out / f"rule_{r.rule.id}.yml"
        if r.sigma is None:
            path.unlink(missing_ok=True)
            report.append(r.report_entry(None))
        else:
            path.write_text(to_yaml(r.sigma), encoding="utf-8", newline="\n")
            report.append(r.report_entry(path.name))
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
