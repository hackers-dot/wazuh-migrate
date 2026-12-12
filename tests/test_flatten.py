"""Tests for if_sid flattening. All fixture rules are written by us (no Wazuh files)."""

from siem_rules_upgrade.flatten import (
    MAX_PATHS, Step, build_index, find_chains, flatten_all, flatten_summary, format_flattened,
    format_step,
)
from siem_rules_upgrade.models import BLOCKING, Condition, Unsupported
from siem_rules_upgrade.parser import parse_rules_text


def flat(xml: str, limit: int = MAX_PATHS) -> dict:
    """Parse rules inside one group, flatten all of them, return {rule id: Flattened}."""
    rules = parse_rules_text(f'<group name="test">{xml}</group>').rules
    index, _ = build_index(rules, [])
    return {f.rule.id: f for f in flatten_all(rules, index, limit)}


def steps(f, n=0) -> list[tuple[int, str, str]]:
    """(rule id, kind, value) of every step in path n."""
    return [(s.rule_id, s.condition.kind, s.condition.value) for s in f.paths[n].steps]


def test_chain_of_depth_3_root_first():
    r = flat("""
      <rule id="1" level="0"><decoded_as>app</decoded_as></rule>
      <rule id="2" level="3"><if_sid>1</if_sid><match>login failed</match></rule>
      <rule id="3" level="5"><if_sid>2</if_sid><srcip>10.0.0.1</srcip></rule>
    """)[3]
    assert len(r.paths) == 1
    assert r.paths[0].rule_ids == [1, 2, 3]
    assert steps(r) == [(1, "decoded_as", "app"), (2, "match", "login failed"), (3, "srcip", "10.0.0.1")]
    assert r.errors == [] and r.unsupported == []


def test_two_parents_give_two_paths():
    r = flat("""
      <rule id="1" level="0"><program_name>a</program_name></rule>
      <rule id="2" level="0"><program_name>b</program_name></rule>
      <rule id="3" level="5"><if_sid>1, 2</if_sid><match>x</match></rule>
    """)[3]
    assert [p.rule_ids for p in r.paths] == [[1, 3], [2, 3]]
    assert steps(r, 1) == [(2, "program_name", "b"), (3, "match", "x")]


def test_cycle_is_an_error_and_other_rules_continue():
    r = flat("""
      <rule id="1" level="1"><if_sid>2</if_sid></rule>
      <rule id="2" level="1"><if_sid>1</if_sid></rule>
      <rule id="3" level="1"><if_sid>1</if_sid></rule>
      <rule id="4" level="1"><match>ok</match></rule>
    """)
    assert r[3].paths == []
    assert r[3].errors == ["if_sid cycle: 3 -> 1 -> 2 -> 1"]
    assert r[4].errors == [] and len(r[4].paths) == 1


def test_missing_parent_drops_only_that_branch():
    r = flat("""
      <rule id="1" level="0"><match>a</match></rule>
      <rule id="2" level="5"><if_sid>1, 999</if_sid></rule>
    """)[2]
    assert [p.rule_ids for p in r.paths] == [[1, 2]]
    assert r.errors == ["rule 2: parent 999 not found"]
    assert r.has_blocking()


def test_blocking_item_in_ancestor_is_inherited():
    r = flat("""
      <rule id="1" level="0"><match>a</match></rule>
      <rule id="2" level="10" frequency="5" timeframe="60"><if_sid>1</if_sid></rule>
      <rule id="3" level="12"><if_sid>2</if_sid><srcip>1.2.3.4</srcip></rule>
    """)[3]
    assert r.unsupported == [
        Unsupported("ancestor 2: frequency/timeframe: event correlation not supported yet", BLOCKING)
    ]


def test_note_in_ancestor_is_not_inherited():
    r = flat("""
      <rule id="1" level="0"><match>a</match><options>no_full_log</options></rule>
      <rule id="2" level="5"><if_sid>1</if_sid></rule>
    """)[2]
    assert r.unsupported == [] and not r.has_blocking()


def test_if_group_parent_is_blocking_with_group_size():
    r = flat("""
      <rule id="1" level="3"><match>a</match><group>auth_fail,</group></rule>
      <rule id="2" level="3"><match>b</match><group>auth_fail,</group></rule>
      <rule id="3" level="8"><if_group>auth_fail</if_group></rule>
      <rule id="4" level="9"><if_sid>3</if_sid></rule>
    """)
    reason = "if_group parent not supported yet: rule 3 needs group 'auth_fail' (2 rules in that group)"
    assert r[3].unsupported == [Unsupported(reason, BLOCKING)]
    assert r[4].unsupported == [Unsupported(reason, BLOCKING)]  # also through an ancestor


def test_path_limit():
    # Each level has two rules whose parents are both rules of the level above: 2^levels paths.
    xml = '<rule id="1" level="0"><match>a</match></rule><rule id="2" level="0"><match>b</match></rule>'
    for level in range(1, 4):
        a, b = level * 10 + 1, level * 10 + 2
        parents = "1, 2" if level == 1 else f"{a - 10}, {b - 10}"
        xml += f'<rule id="{a}" level="1"><if_sid>{parents}</if_sid></rule>'
        xml += f'<rule id="{b}" level="1"><if_sid>{parents}</if_sid></rule>'
    r = flat(xml, limit=4)
    assert len(r[21].paths) == 4 and r[21].unsupported == []          # exactly 4: fine
    assert len(r[31].paths) == 4                                       # 8 paths cut to 4
    assert r[31].unsupported == [
        Unsupported("more than 4 if_sid paths: only the first 4 are kept", BLOCKING)
    ]


def test_find_chains_root():
    rules = parse_rules_text('<group name="g"><rule id="1" level="1"/></group>').rules
    assert find_chains(rules[0], {1: rules[0]}) == ([rules], [], False)


def test_build_index_custom_replaces_base():
    base = parse_rules_text('<group name="g"><rule id="1" level="1"/></group>', "base.xml").rules
    custom = parse_rules_text('<group name="g"><rule id="1" level="9"/></group>', "local.xml").rules
    index, warnings = build_index(base, custom)
    assert index[1].level == 9
    assert warnings == ["rule 1 in local.xml replaces the one in base.xml"]


def test_format_step():
    assert format_step(Step(5, Condition("match", None, "^Failed"))) == "[5] match = ^Failed   (osmatch)"
    assert format_step(Step(5, Condition("field", "a.b", "x", {"type": "pcre2", "negate": "yes"}))) \
        == "[5] field a.b = x   (pcre2, negate)"
    assert format_step(Step(5, Condition("srcip", None, "1.1.1.1"))) == "[5] srcip = 1.1.1.1"


def test_format_flattened_and_summary():
    r = flat("""
      <rule id="1" level="0"><decoded_as>app</decoded_as></rule>
      <rule id="2" level="5"><if_sid>1, 999</if_sid><srcip>1.1.1.1</srcip></rule>
    """)
    assert format_flattened(r[2]) == [
        "rule 2  path 1 (1 > 2):",
        "  [1] decoded_as = app",
        "  [2] srcip = 1.1.1.1",
        "  ERROR rule 2: parent 999 not found",
    ]
    assert flatten_summary(list(r.values())) == [
        "rules flattened: 2",
        "rules with errors (cycle or missing parent): 1",
        "rules with no blocking items at all: 1",
        "rules with more than one path: 0",
        "max paths for one rule: 1 (rule 1)",
        "rules over the path limit: 0",
    ]
