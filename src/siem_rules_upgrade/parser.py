"""Read Wazuh 4.x XML rule files into Rule objects (standard library only)."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from siem_rules_upgrade.models import (
    BLOCKING, NOTE, Condition, ParseIssue, ParseResult, Rule, Unsupported,
)

# Child tags that become a Condition. Anything else not handled below goes to Rule.unsupported.
CONDITION_TAGS = {
    "match", "regex", "decoded_as", "category", "field", "srcip", "dstip", "srcport",
    "dstport", "user", "program_name", "hostname", "system_name", "protocol", "action",
    "status", "url", "data", "extra_data", "location", "id",
}

# Wazuh 4.x rules.html, section of each tag: "If <tag> label is declared multiple times within the
# rule ... The resulting value is their concatenation. The resulting value of an attribute
# corresponds to the one specified in the last label."
# https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
# <field> is NOT in this set: repeated <field> tags are "evaluated as logical AND conditions".
CONCAT_TAGS = {
    "match", "regex", "srcip", "dstip", "srcport", "dstport", "data", "extra_data", "user",
    "system_name", "program_name", "protocol", "hostname", "id", "url", "location", "action",
    "status",
}

# Condition tags whose value is not a pattern (no type= attribute).
NON_PATTERN_TAGS = {"decoded_as", "category", "srcip", "dstip"}

# Tags we know but cannot convert yet. All of them change detection, so they are blocking.
BLOCKING_TAG_REASONS = {
    "if_matched_sid": "correlation with earlier events not supported yet",
    "if_matched_group": "correlation with earlier events not supported yet",
    "list": "CDB list lookup not supported yet",
    "if_fts": "first-time-seen detection not supported yet",
}

# <options> values that only change alert output (checked against the default ruleset).
NOTE_OPTIONS = {"no_full_log", "no_log", "no_email_alert", "alert_by_email", "no_counter"}

# Rule attributes handled directly; every other attribute is kept in options AND reported.
HANDLED_RULE_ATTRS = {"id", "level", "noalert"}

XML_DECLARATION = re.compile(r"^\s*<\?xml[^>]*\?>")
# $NAME is a variable; \$NAME is an escaped literal dollar sign inside a regex, so skip it.
VARIABLE = re.compile(r"(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)")
# A "<" that cannot start a tag: "\<" or "<" not followed by a letter, "/", "!" or "?".
STRAY_LT = re.compile(r"\\<|<(?![A-Za-z/!?])")
COMMENT = re.compile(r"<!--.*?-->", re.S)
# An XML entity such as &amp; &lt; &#60; &#x3C;
ENTITY = re.compile(r"&(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#x[0-9A-Fa-f]+);")
RAW_RULE = re.compile(r"(?<!\\)<rule\b[^>]*?/>|(?<!\\)<rule\b.*?</rule\s*>", re.S)


def split_list(text: str | None) -> list[str]:
    """Split 'a, b c,' on commas and spaces, dropping empty items."""
    return [part for part in re.split(r"[,\s]+", text or "") if part]


def parse_rules_text(text: str, source_file: str = "<text>") -> ParseResult:
    """Parse the text of a rules file. Broken XML (even in lenient mode) raises ET.ParseError."""
    result = ParseResult()
    root = _parse_xml(text, source_file, result)
    raw_texts = _match_raw_texts(text, root, source_file, result)
    _collect(root, [], {}, raw_texts, source_file, result)
    return result


def parse_rules_file(path: str | Path) -> ParseResult:
    """Read a rules file from disk and parse it. The file is never modified."""
    path = Path(path)
    return parse_rules_text(path.read_text(encoding="utf-8"), str(path))


def parse_path(path: str | Path) -> ParseResult:
    """Parse one file, or every *.xml file in a folder. A broken file becomes a file-level error."""
    path = Path(path)
    total = ParseResult(files=sorted(path.glob("*.xml")) if path.is_dir() else [path])
    for file in total.files:
        try:
            result = parse_rules_file(file)
        except (ET.ParseError, UnicodeDecodeError) as err:
            total.errors.append(ParseIssue(str(file), None, f"file could not be read: {err}"))
            continue
        total.rules += result.rules
        total.errors += result.errors
        total.warnings += result.warnings
    return total


def wrap(text: str) -> str:
    """Wrap a rules file in one temporary root element so it becomes single-root XML.

    No newline is added, so line numbers in error messages match the real file.
    """
    return f"<siem_rules_upgrade_root>{XML_DECLARATION.sub('', text)}</siem_rules_upgrade_root>"


def keep_entities_literal(text: str) -> str:
    """Escape every '&' so the XML parser keeps '&amp;' as the 5 characters '&amp;'.

    Wazuh 4.x "doesn't decode XML entities" (4.x regex.html, "Matching < and > characters"):
    https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/regex.html
    A bare '&' is also accepted this way, like Wazuh does.
    """
    return text.replace("&", "&amp;")


def escape_stray_lt(text: str) -> tuple[str, int]:
    """Lenient mode: turn every '<' that cannot start a tag into '&lt;'. Returns (text, count)."""
    return STRAY_LT.subn(lambda m: m.group(0)[:-1] + "&lt;", text)


def _parse_xml(text: str, source_file: str, result: ParseResult) -> ET.Element:
    """Parse strictly; if that fails, retry once in lenient mode and record a warning."""
    text = keep_entities_literal(text)
    try:
        return ET.fromstring(wrap(text))
    except ET.ParseError as strict_error:
        escaped, count = escape_stray_lt(text)
        try:
            root = ET.fromstring(wrap(escaped))
        except ET.ParseError:
            raise strict_error from None  # its line/column point at the real file
        result.warnings.append(ParseIssue(
            source_file, None,
            f"strict XML parsing failed ({strict_error}); parsed in lenient mode "
            f"after escaping {count} '<' character(s)",
        ))
        return root


def _match_raw_texts(
    text: str, root: ET.Element, source_file: str, result: ParseResult
) -> dict[int, str]:
    """Find each <rule>'s original text in the file, keyed by id() of its element."""
    # Blank out comments with spaces (same length) so a commented-out rule is not found.
    blanked = COMMENT.sub(lambda m: " " * len(m.group(0)), text)
    spans = [m.span() for m in RAW_RULE.finditer(blanked)]
    elements = list(root.iter("rule"))
    if len(spans) != len(elements):
        result.warnings.append(ParseIssue(
            source_file, None, "could not locate original rule text; raw_xml is re-serialized"
        ))
        return {}
    return {id(e): text[start:end] for e, (start, end) in zip(elements, spans)}


def substitute_variables(value: str, variables: dict[str, str]) -> tuple[str, list[str]]:
    """Replace each $NAME with its value. Returns (new value, names that were not defined)."""
    missing = [name for name in VARIABLE.findall(value) if name not in variables]
    new_value = VARIABLE.sub(lambda m: variables.get(m.group(1), m.group(0)), value)
    return new_value, missing


def stray_texts(elem: ET.Element) -> list[str]:
    """Non-whitespace text sitting directly inside elem, between its child tags."""
    pieces = [elem.text] + [child.tail for child in elem]
    return [p.strip() for p in pieces if p and p.strip()]


def _collect(
    elem: ET.Element,
    groups: list[str],
    variables: dict[str, str],
    raw_texts: dict[int, str],
    source_file: str,
    result: ParseResult,
) -> None:
    """Walk the file in order: remember <var>s, descend into <group>s, parse each <rule>."""
    for text in stray_texts(elem):
        result.warnings.append(ParseIssue(source_file, None, f"stray text {text[:40]!r} ignored"))
    for child in elem:
        if child.tag == "var":
            # Like Wazuh, a variable is only known to rules that come after it.
            variables[child.get("name", "")] = (child.text or "").strip()
        elif child.tag == "group":
            names = groups + split_list(child.get("name"))
            _collect(child, names, variables, raw_texts, source_file, result)
        elif child.tag == "rule":
            try:
                rule = parse_rule(child, groups, source_file, variables)
            except ValueError as err:
                result.errors.append(ParseIssue(source_file, child.get("id"), str(err)))
                continue
            rule.raw_xml = raw_texts.get(id(child), rule.raw_xml)
            result.rules.append(rule)
        else:
            result.errors.append(
                ParseIssue(source_file, None, f"<{child.tag}> outside a rule is not handled")
            )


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
        raw_xml=_element_text(elem),
    )
    _check_rule_attributes(rule)
    for text in stray_texts(elem):
        _report(rule, f"stray text {text[:40]!r} inside rule ignored")
    for child in elem:
        _add_child(rule, child, variables or {})
    return rule


def _element_text(elem: ET.Element) -> str:
    """Serialize one element without the text that follows it (its tail)."""
    tail, elem.tail = elem.tail, None
    try:
        return ET.tostring(elem, encoding="unicode")
    finally:
        elem.tail = tail


def _to_int(text: str, what: str) -> int:
    """Convert text to int, with a readable error instead of Python's default one."""
    try:
        return int(text)
    except ValueError:
        raise ValueError(f"{what} {text!r} is not a number") from None


def _report(rule: Rule, reason: str, severity: str = BLOCKING) -> None:
    """Add one unsupported item. Anything not known to be harmless is blocking."""
    rule.unsupported.append(Unsupported(reason, severity))


def _check_rule_attributes(rule: Rule) -> None:
    """Report every rule attribute (frequency, ignore, ...) we cannot convert yet."""
    if "frequency" in rule.options or "timeframe" in rule.options:
        _report(rule, "frequency/timeframe: event correlation not supported yet")
    for name in rule.options:
        if name == "ignore":
            _report(rule, "attribute ignore: alert suppression time not converted", NOTE)
        elif name not in HANDLED_RULE_ATTRS | {"frequency", "timeframe"}:
            _report(rule, f"attribute {name}: not handled yet")


def _add_condition(rule: Rule, new: Condition) -> None:
    """Add a condition. A repeated CONCAT_TAGS tag is merged into the first one, as Wazuh 4.x does:
    values are concatenated and the attributes are those of the last tag."""
    if new.kind in CONCAT_TAGS:
        for old in rule.conditions:
            if old.kind == new.kind:
                old.value += new.value
                old.attributes = new.attributes
                _report(rule, f"<{new.kind}> repeated: values concatenated as Wazuh 4.x does", NOTE)
                return
    rule.conditions.append(new)


def _add_child(rule: Rule, child: ET.Element, variables: dict[str, str]) -> None:
    """Store one child tag of a <rule> in the right place on the Rule."""
    tag, text = child.tag, (child.text or "").strip()
    if tag == "description":
        rule.description += text  # repeated <description>: "their concatenation" (4.x rules.html)
    elif tag == "if_sid":
        rule.if_sid += [_to_int(x, "if_sid") for x in split_list(text)]
    elif tag == "if_group":
        rule.if_group += split_list(text)
    elif tag == "group":
        rule.groups += split_list(text)
    elif tag == "mitre":
        rule.mitre_ids += [(i.text or "").strip() for i in child if i.tag == "id"]
    elif tag == "info":
        rule.info.append((child.get("type"), text))
        _report(rule, "<info>: not converted yet (future Sigma references)", NOTE)
    elif tag == "options":
        for value in split_list(text):
            severity = NOTE if value in NOTE_OPTIONS else BLOCKING
            _report(rule, f"<options> {value}: not converted yet", severity)
    elif tag in CONDITION_TAGS:
        attrs = dict(child.attrib)
        name = attrs.pop("name", None) if tag == "field" else None
        raw = child.text or ""  # NOT stripped: Wazuh keeps edge spaces (notes 8.4, item 9)
        if raw.strip(" ") != raw.strip():
            _report(rule, f"<{tag}>: tab or newline at the edge of the value: not verified")
        elif raw != raw.strip() and tag in NON_PATTERN_TAGS:
            _report(rule, f"<{tag}>: space at the edge of the value: only verified for pattern tags")
        value, missing = substitute_variables(raw, variables)
        for m in missing:
            _report(rule, f"<{tag}>: undefined variable ${m}")
        for entity in ENTITY.findall(value):
            _report(rule, f"<{tag}>: {entity} kept literally (Wazuh 4.x does not decode entities)", NOTE)
        _add_condition(rule, Condition(kind=tag, name=name, value=value, attributes=attrs))
    elif tag in BLOCKING_TAG_REASONS:
        _report(rule, f"<{tag}>: {BLOCKING_TAG_REASONS[tag]}")
    elif tag.startswith(("same_", "different_", "not_same_")):
        _report(rule, f"<{tag}>: correlation field not supported yet")
    else:
        _report(rule, f"<{tag}>: not handled yet")
