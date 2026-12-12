"""Flatten if_sid chains: Wazuh 5 has no if_sid, so a rule must carry its ancestors' conditions.

Wazuh 4.x if_sid (rules.html, "if_sid"): with several ids, "The rule 100110 is triggered when
either of the parent rules has matched", so several parents = OR = one path per parent.
https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
"""

from collections import Counter
from dataclasses import dataclass, field

from siem_rules_upgrade.models import BLOCKING, Condition, Rule, Unsupported
from siem_rules_upgrade.scope import DEFAULT_REGEX_TYPE

MAX_PATHS = 64


@dataclass
class Step:
    """One condition of a flattened path, with the id of the rule it came from."""

    rule_id: int
    condition: Condition


@dataclass
class FlatPath:
    """One parent branch: all its conditions must match (AND). Root first, the rule itself last."""

    rule_ids: list[int]
    steps: list[Step]


@dataclass
class Flattened:
    """A rule with its paths (OR between paths), plus everything that blocks a faithful conversion."""

    rule: Rule
    paths: list[FlatPath] = field(default_factory=list)
    unsupported: list[Unsupported] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def has_blocking(self) -> bool:
        """True if an error or a blocking item (own or inherited) stops a faithful conversion."""
        return bool(self.errors) or any(u.severity == BLOCKING for u in self.unsupported)


def build_index(base: list[Rule], custom: list[Rule]) -> tuple[dict[int, Rule], list[str]]:
    """Map rule id -> Rule. Custom rules come last, so they replace base rules with the same id.

    Returns (index, warnings); every replaced rule gives one warning.
    """
    index: dict[int, Rule] = {}
    warnings = []
    for rule in base + custom:
        old = index.get(rule.id)
        if old is not None and old is not rule:
            warnings.append(f"rule {rule.id} in {rule.source_file} replaces the one in {old.source_file}")
        index[rule.id] = rule
    return index, warnings


def find_chains(
    rule: Rule, index: dict[int, Rule], limit: int = MAX_PATHS, _trail: tuple[int, ...] = ()
) -> tuple[list[list[Rule]], list[str], bool]:
    """Every if_sid chain from a root down to `rule` (root first).

    Returns (chains, errors, truncated). A cycle or a missing parent drops only that branch and
    adds an error. At most `limit` chains are kept; `truncated` says if more existed.
    """
    trail = _trail + (rule.id,)
    if not rule.if_sid:
        return [[rule]], [], False
    chains, errors, truncated = [], [], False
    for parent_id in rule.if_sid:
        if parent_id in trail:
            errors.append("if_sid cycle: " + " -> ".join(map(str, trail + (parent_id,))))
        elif parent_id not in index:
            errors.append(f"rule {rule.id}: parent {parent_id} not found")
        else:
            # ponytail: no memo, fine for real depths (max 6); memoize per id if a ruleset gets slow.
            sub, sub_errors, sub_truncated = find_chains(index[parent_id], index, limit, trail)
            chains += [chain + [rule] for chain in sub]
            errors += sub_errors
            truncated |= sub_truncated
    if len(chains) > limit:
        chains, truncated = chains[:limit], True
    return chains, list(dict.fromkeys(errors)), truncated


def group_sizes(index: dict[int, Rule]) -> Counter:
    """How many rules belong to each group name."""
    return Counter(g for rule in index.values() for g in set(rule.groups))


def flatten_rule(
    rule: Rule, index: dict[int, Rule], sizes: Counter, limit: int = MAX_PATHS
) -> Flattened:
    """Flatten one rule: its paths, its own unsupported items plus the inherited blocking ones."""
    chains, errors, truncated = find_chains(rule, index, limit)
    result = Flattened(rule, errors=errors, unsupported=list(rule.unsupported))
    result.paths = [
        FlatPath([r.id for r in chain], [Step(r.id, c) for r in chain for c in r.conditions])
        for chain in chains
    ]
    ancestors = {r.id: r for chain in chains for r in chain[:-1]}
    reasons = [f"ancestor {a.id}: {u.reason}"
               for a in ancestors.values() for u in a.unsupported if u.severity == BLOCKING]
    reasons += [f"if_group parent not supported yet: rule {r.id} needs group '{g}' "
                f"({sizes[g]} rules in that group)"
                for r in [rule, *ancestors.values()] for g in r.if_group]
    if truncated:
        reasons.append(f"more than {limit} if_sid paths: only the first {limit} are kept")
    result.unsupported += [Unsupported(r, BLOCKING) for r in dict.fromkeys(reasons)]
    return result


def flatten_all(rules: list[Rule], index: dict[int, Rule], limit: int = MAX_PATHS) -> list[Flattened]:
    """Flatten every rule in `rules` against the same index."""
    sizes = group_sizes(index)
    return [flatten_rule(rule, index, sizes, limit) for rule in rules]


def format_step(step: Step) -> str:
    """One readable line, e.g. '[5716] match = ^Failed   (osmatch)'."""
    c = step.condition
    attrs = dict(c.attributes)
    notes = []
    regex_type = attrs.pop("type", None) or DEFAULT_REGEX_TYPE.get(c.kind)
    if regex_type:
        notes.append(regex_type)
    if attrs.pop("negate", "no") == "yes":
        notes.append("negate")
    notes += [f"{k}={v}" for k, v in attrs.items()]
    name = f"{c.kind} {c.name}" if c.name else c.kind
    return f"[{step.rule_id}] {name} = {c.value}" + (f"   ({', '.join(notes)})" if notes else "")


def format_flattened(f: Flattened) -> list[str]:
    """All lines printed by `flatten` for one rule."""
    lines = []
    for n, path in enumerate(f.paths, 1):
        lines.append(f"rule {f.rule.id}  path {n} ({' > '.join(map(str, path.rule_ids))}):")
        lines += [f"  {format_step(s)}" for s in path.steps] or ["  (no conditions)"]
    if not f.paths:
        lines.append(f"rule {f.rule.id}  no complete path")
    lines += [f"  ERROR {e}" for e in f.errors]
    lines += [f"  {u.severity.upper()} {u.reason}" for u in f.unsupported]
    return lines


def flatten_summary(results: list[Flattened]) -> list[str]:
    """Totals for `flatten --summary`."""
    most = max(results, key=lambda f: len(f.paths), default=None)
    return [
        f"rules flattened: {len(results)}",
        f"rules with errors (cycle or missing parent): {sum(1 for f in results if f.errors)}",
        f"rules with no blocking items at all: {sum(1 for f in results if not f.has_blocking())}",
        f"rules with more than one path: {sum(1 for f in results if len(f.paths) > 1)}",
        f"max paths for one rule: {len(most.paths) if most else 0}"
        + (f" (rule {most.rule.id})" if most else ""),
        f"rules over the path limit: "
        f"{sum(1 for f in results if any(u.reason.startswith('more than') for u in f.unsupported))}",
    ]
