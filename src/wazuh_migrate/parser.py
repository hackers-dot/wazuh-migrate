"""Read Wazuh 4.x XML rule files into Rule objects (standard library only)."""

import re
import warnings
import xml.etree.ElementTree as ET
from pathlib import Path

from wazuh_migrate.models import Condition, Rule

# Child tags that become a Condition. Anything else not handled below goes to Rule.unsupported.
CONDITION_TAGS = {
    "match", "regex", "decoded_as", "category", "field", "srcip", "dstip", "srcport",
    "dstport", "user", "program_name", "hostname", "system_name", "protocol", "action",
    "status", "url", "data", "extra_data", "location", "id",
}

# Tags we know but cannot convert yet, with the reason shown in the report.
UNSUPPORTED_REASONS = {
    "if_matched_sid": "correlation with earlier events not supported yet",
    "if_matched_group": "correlation with earlier events not supported yet",
    "list": "CDB list lookup not supported yet",
}

# Rule attributes handled directly; every other attribute is kept in options AND reported.
HANDLED_RULE_ATTRS = {"id", "level", "noalert"}

XML_DECLARATION = re.compile(r"^\s*<\?xml[^>]*\?>")


def split_list(text: str | None) -> list[str]:
    """Split 'a, b c,' on commas and spaces, dropping empty items."""
    return [part for part in re.split(r"[,\s]+", text or "") if part]


def parse_rules_text(text: str, source_file: str = "<text>") -> list[Rule]:
    """Parse the text of a rules file and return every <rule> in it."""
    # Rule files have many top-level <group>s, so they are not single-root XML.
    # Wrap them in one temporary root. No newline is added, so error line numbers stay correct.
    text = XML_DECLARATION.sub("", text)
    root = ET.fromstring(f"<wazuh_migrate_root>{text}</wazuh_migrate_root>")
    rules: list[Rule] = []
    _collect(root, [], source_file, rules)
    return rules


def parse_rules_file(path: str | Path) -> list[Rule]:
    """Read a rules file from disk and parse it."""
    path = Path(path)
    return parse_rules_text(path.read_text(encoding="utf-8"), str(path))


def _collect(elem: ET.Element, groups: list[str], source_file: str, rules: list[Rule]) -> None:
    """Walk <group> elements (which can nest) and parse each <rule> inside them."""
    for child in elem:
        if child.tag == "group":
            _collect(child, groups + split_list(child.get("name")), source_file, rules)
        elif child.tag == "rule":
            rules.append(parse_rule(child, groups, source_file))
        else:
            # ponytail: top-level <var> etc. only warn; add variable substitution when real files need it.
            warnings.warn(f"{source_file}: top-level <{child.tag}> is not handled yet")


def parse_rule(elem: ET.Element, groups: list[str], source_file: str) -> Rule:
    """Turn one <rule> element into a Rule."""
    if "id" not in elem.attrib or "level" not in elem.attrib:
        raise ValueError(f"{source_file}: <rule> is missing its id or level attribute")
    rule = Rule(
        id=int(elem.get("id")),
        level=int(elem.get("level")),
        groups=list(groups),
        options={k: v for k, v in elem.attrib.items() if k not in ("id", "level")},
        source_file=source_file,
        raw_xml=ET.tostring(elem, encoding="unicode").strip(),
    )
    _check_rule_attributes(rule)
    for child in elem:
        _add_child(rule, child)
    return rule


def _check_rule_attributes(rule: Rule) -> None:
    """Report every rule attribute (frequency, ignore, ...) we cannot convert yet."""
    if "frequency" in rule.options or "timeframe" in rule.options:
        rule.unsupported.append("frequency/timeframe: event correlation not supported yet")
    for name in rule.options:
        if name not in HANDLED_RULE_ATTRS | {"frequency", "timeframe"}:
            rule.unsupported.append(f"attribute {name}: not handled yet")


def _add_child(rule: Rule, child: ET.Element) -> None:
    """Store one child tag of a <rule> in the right place on the Rule."""
    tag, text = child.tag, (child.text or "").strip()
    if tag == "description":
        rule.description = text
    elif tag == "if_sid":
        rule.if_sid += [int(x) for x in split_list(text)]
    elif tag == "if_group":
        rule.if_group += split_list(text)
    elif tag == "group":
        rule.groups += split_list(text)
    elif tag == "mitre":
        rule.mitre_ids += [(i.text or "").strip() for i in child if i.tag == "id"]
    elif tag in CONDITION_TAGS:
        attrs = dict(child.attrib)
        name = attrs.pop("name", None) if tag == "field" else None
        rule.conditions.append(Condition(kind=tag, name=name, value=text, attributes=attrs))
    elif tag in UNSUPPORTED_REASONS:
        rule.unsupported.append(f"<{tag}>: {UNSUPPORTED_REASONS[tag]}")
    elif tag.startswith(("same_", "different_", "not_same_")):
        rule.unsupported.append(f"<{tag}>: correlation field not supported yet")
    else:
        rule.unsupported.append(f"<{tag}>: not handled yet")
