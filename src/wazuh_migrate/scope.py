"""Scope analysis: what do rules use, so we know how much a converter can cover."""

from collections import Counter

from wazuh_migrate.models import Rule

# Default `type` of each tag that accepts one, from the attribute tables of the 4.x rules page:
# https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
# <action>'s default cell is unclear there ("Use type attribute only for regular expression
# match. It must be omitted if the action field tries to match a string."), so it is None.
DEFAULT_REGEX_TYPE = {
    "match": "osmatch", "regex": "osregex", "field": "osregex",
    "srcport": "osmatch", "dstport": "osmatch", "data": "osmatch", "extra_data": "osmatch",
    "user": "osmatch", "system_name": "osmatch", "program_name": "osmatch",
    "protocol": "osmatch", "hostname": "osmatch", "id": "osmatch", "url": "osmatch",
    "location": "osmatch", "status": "osmatch", "action": None,
}

FREE_TEXT = {"match", "regex"}
DECODER_NAME = {"decoded_as", "program_name"}

# Scope categories, in the order they are printed.
NO_CONDITIONS = "no conditions of their own (only parents)"
FIELD_ONLY = "only <field> conditions"
FREE_TEXT_ONLY = "only <match>/<regex> (free text on the log)"
DECODER_ONLY = "only decoded_as / program_name"
STATIC_ONLY = "only other decoded fields (srcip, user, id, ...)"
MIXED = "mixed"
CATEGORIES = [NO_CONDITIONS, FIELD_ONLY, FREE_TEXT_ONLY, DECODER_ONLY, STATIC_ONLY, MIXED]


def classify(rule: Rule) -> str:
    """Put a rule in one scope category, looking only at its own conditions (not parents)."""
    kinds = {c.kind for c in rule.conditions}
    if not kinds:
        return NO_CONDITIONS
    if kinds == {"field"}:
        return FIELD_ONLY
    if kinds <= FREE_TEXT:
        return FREE_TEXT_ONLY
    if kinds <= DECODER_NAME:
        return DECODER_ONLY
    if not kinds & (FREE_TEXT | DECODER_NAME | {"field"}):
        return STATIC_ONLY
    return MIXED


def parent_depths(rules: list[Rule]) -> dict[int, int]:
    """Length of the longest if_sid chain above each rule (0 = no if_sid).

    A parent id that is not in `rules` ends the chain. A cycle also ends it.
    """
    by_id = {r.id: r for r in rules}
    depths: dict[int, int] = {}

    def depth(rule_id: int, path: frozenset[int]) -> int:
        if rule_id in depths:
            return depths[rule_id]
        rule = by_id.get(rule_id)
        if rule is None or not rule.if_sid or rule_id in path:
            return 0
        d = 1 + max(depth(p, path | {rule_id}) for p in rule.if_sid)
        depths[rule_id] = d
        return d

    # ponytail: recursion is fine for real chains (single digits); an iterative walk if one hits ~900.
    return {r.id: depth(r.id, frozenset()) for r in rules}


def regex_types(rules: list[Rule], kinds: set[str] | None = None) -> Counter:
    """Count conditions by regex type (explicit `type=` or the 4.x default for that tag)."""
    counts: Counter = Counter()
    for rule in rules:
        for c in rule.conditions:
            if c.kind in DEFAULT_REGEX_TYPE and (kinds is None or c.kind in kinds):
                counts[c.attributes.get("type") or DEFAULT_REGEX_TYPE[c.kind] or "unclear default"] += 1
    return counts


def scope_lines(rules: list[Rule]) -> list[str]:
    """Human-readable scope report for `inspect --scope`."""
    categories = Counter(classify(r) for r in rules)
    depths = parent_depths(rules)
    known = {r.id for r in rules}
    missing_parents = {p for r in rules for p in r.if_sid if p not in known}
    lines = [f"rules: {len(rules)}", "scope (own conditions only):"]
    lines += [f"  {categories[c]:6}  {c}" for c in CATEGORIES]
    lines += [
        f"rules using <match>/<regex> at all: "
        f"{sum(1 for r in rules if any(c.kind in FREE_TEXT for c in r.conditions))}",
        f"rules with if_sid: {sum(1 for r in rules if r.if_sid)}",
        f"rules with if_group: {sum(1 for r in rules if r.if_group)}",
        f"max if_sid chain depth: {max(depths.values(), default=0)}",
        f"if_sid parent ids not found in these files: {len(missing_parents)}",
    ]
    for title, kinds in [("all typed conditions", None), ("<match>", {"match"}),
                         ("<regex>", {"regex"}), ("<field>", {"field"})]:
        counts = regex_types(rules, kinds)
        lines.append(f"regex types, {title}: " + (", ".join(f"{t}={n}" for t, n in counts.most_common()) or "-"))
    return lines
