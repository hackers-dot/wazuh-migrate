"""Read Wazuh 4.x XML rule files into Rule objects (standard library only)."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from wazuh_migrate.models import Condition, Rule, RuleError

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
# $NAME is a variable; \$NAME is an escaped literal dollar sign inside a regex, so skip it.
VARIABLE = re.compile(r"(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)")


def split_list(text: str | None) -> list[str]:
    """Split 'a, b c,' on commas and spaces, dropping empty items."""
    return [part for part in re.split(r"[,\s]+", text or "") if part]


def parse_rules_text(text: str, source_file: str = "<text>") -> tuple[list[Rule], list[RuleError]]:
    """Parse the text of a rules file. Returns (rules, errors for rules that could not be parsed).

    Broken XML in the file raises xml.etree.ElementTree.ParseError.
    """
    # Rule files have many top-level <group>s, so they are not single-root XML.
    # Wrap them in one temporary root. No newline is added, so error line numbers stay correct.
    text = XML_DECLARATION.sub("", text)
    root = ET.fromstring(f"<wazuh_migrate_root>{text}</wazuh_migrate_root>")
    rules: list[Rule] = []
    errors: list[RuleError] = []
    _collect(root, [], {}, source_file, rules, errors)
    return rules, errors


def parse_rules_file(path: str | Path) -> tuple[list[Rule], list[RuleError]]:
    """Read a rules file from disk and parse it."""
    path = Path(path)
    return parse_rules_text(path.read_text(encoding="utf-8"), str(path))


def parse_path(path: str | Path) -> tuple[list[Path], list[Rule], list[RuleError]]:
    """Parse one file, or every *.xml file in a folder. A broken file becomes a file-level error."""
    path = Path(path)
    files = sorted(path.glob("*.xml")) if path.is_dir() else [path]
    rules: list[Rule] = []
    errors: list[RuleError] = []
    for file in files:
        try:
            file_rules, file_errors = parse_rules_file(file)
        except (ET.ParseError, UnicodeDecodeError) as err:
            errors.append(RuleError(str(file), None, f"file could not be read: {err}"))
            continue
        rules += file_rules
        errors += file_errors
    return files, rules, errors


def substitute_variables(value: str, variables: dict[str, str]) -> tuple[str, list[str]]:
    """Replace each $NAME with its value. Returns (new value, names that were not defined)."""
    missing = [name for name in VARIABLE.findall(value) if name not in variables]
    new_value = VARIABLE.sub(lambda m: variables.get(m.group(1), m.group(0)), value)
    return new_value, missing


def _collect(
    elem: ET.Element,
    groups: list[str],
    variables: dict[str, str],
    source_file: str,
    rules: list[Rule],
    errors: list[RuleError],
) -> None:
    """Walk the file in order: remember <var>s, descend into <group>s, parse each <rule>."""
    for child in elem:
        if child.tag == "var":
            # Like Wazuh, a variable is only known to rules that come after it.
            variables[child.get("name", "")] = (child.text or "").strip()
        elif child.tag == "group":
            names = groups + split_list(child.get("name"))
            _collect(child, names, variables, source_file, rules, errors)
        elif child.tag == "rule":
            try:
                rules.append(parse_rule(child, groups, source_file, variables))
            except ValueError as err:
                errors.append(RuleError(source_file, child.get("id"), str(err)))
        else:
            errors.append(RuleError(source_file, None, f"<{child.tag}> outside a rule is not handled"))


def parse_rule(
    elem: ET.Element, groups: list[str], source_file: str, variables: dict[str, str] | None = None
) -> Rule:
    """Turn one <rule> element into a Rule. Raises ValueError if the rule is invalid."""
    if "id" not in elem.attrib or "level" not in elem.attrib:
        raise ValueError("<rule> is missing its id or level attribute")
    rule = Rule(
        id=_to_int(elem.get("id"), "id"),
        level=_to_int(elem.get("level"), "level"),
        groups=list(groups),
        options={k: v for k, v in elem.attrib.items() if k not in ("id", "level")},
        source_file=source_file,
        raw_xml=ET.tostring(elem, encoding="unicode").strip(),
    )
    _check_rule_attributes(rule)
    for child in elem:
        _add_child(rule, child, variables or {})
    return rule


def _to_int(text: str, what: str) -> int:
    """Convert text to int, with a readable error instead of Python's default one."""
    try:
        return int(text)
    except ValueError:
        raise ValueError(f"{what} {text!r} is not a number") from None


def _check_rule_attributes(rule: Rule) -> None:
    """Report every rule attribute (frequency, ignore, ...) we cannot convert yet."""
    if "frequency" in rule.options or "timeframe" in rule.options:
        rule.unsupported.append("frequency/timeframe: event correlation not supported yet")
    for name in rule.options:
        if name not in HANDLED_RULE_ATTRS | {"frequency", "timeframe"}:
            rule.unsupported.append(f"attribute {name}: not handled yet")


def _add_child(rule: Rule, child: ET.Element, variables: dict[str, str]) -> None:
    """Store one child tag of a <rule> in the right place on the Rule."""
    tag, text = child.tag, (child.text or "").strip()
    if tag == "description":
        rule.description = text
    elif tag == "if_sid":
        rule.if_sid += [_to_int(x, "if_sid") for x in split_list(text)]
    elif tag == "if_group":
        rule.if_group += split_list(text)
    elif tag == "group":
        rule.groups += split_list(text)
    elif tag == "mitre":
        rule.mitre_ids += [(i.text or "").strip() for i in child if i.tag == "id"]
    elif tag in CONDITION_TAGS:
        attrs = dict(child.attrib)
        name = attrs.pop("name", None) if tag == "field" else None
        value, missing = substitute_variables(text, variables)
        rule.unsupported += [f"<{tag}>: undefined variable ${m}" for m in missing]
        rule.conditions.append(Condition(kind=tag, name=name, value=value, attributes=attrs))
    elif tag in UNSUPPORTED_REASONS:
        rule.unsupported.append(f"<{tag}>: {UNSUPPORTED_REASONS[tag]}")
    elif tag.startswith(("same_", "different_", "not_same_")):
        rule.unsupported.append(f"<{tag}>: correlation field not supported yet")
    else:
        rule.unsupported.append(f"<{tag}>: not handled yet")
