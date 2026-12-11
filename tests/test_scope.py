"""Tests for the scope analysis."""

from wazuh_migrate.models import Condition, Rule
from wazuh_migrate.scope import (
    DECODER_ONLY, FIELD_ONLY, FREE_TEXT_ONLY, MIXED, NO_CONDITIONS, STATIC_ONLY,
    classify, parent_depths, regex_types, scope_lines,
)


def rule(rule_id: int, *kinds: str, if_sid=(), **attrs) -> Rule:
    """A small Rule with one condition per kind (all with the same attributes)."""
    conds = [Condition(kind=k, name="f" if k == "field" else None, value="v", attributes=dict(attrs))
             for k in kinds]
    return Rule(id=rule_id, level=1, conditions=conds, if_sid=list(if_sid))


def test_classify():
    assert classify(rule(1, if_sid=[5])) == NO_CONDITIONS
    assert classify(rule(1, "field", "field")) == FIELD_ONLY
    assert classify(rule(1, "match", "regex")) == FREE_TEXT_ONLY
    assert classify(rule(1, "decoded_as")) == DECODER_ONLY
    assert classify(rule(1, "program_name", "decoded_as")) == DECODER_ONLY
    assert classify(rule(1, "srcip", "user")) == STATIC_ONLY
    assert classify(rule(1, "match", "srcip")) == MIXED
    assert classify(rule(1, "field", "decoded_as")) == MIXED


def test_parent_depths_chain_missing_parent_and_cycle():
    rules = [
        rule(1),
        rule(2, if_sid=[1]),
        rule(3, if_sid=[2, 1]),     # longest path wins: 3 -> 2 -> 1
        rule(4, if_sid=[999]),      # parent not in the set: one hop
        rule(5, if_sid=[6]), rule(6, if_sid=[5]),  # cycle must not hang
    ]
    depths = parent_depths(rules)
    assert depths[1] == 0 and depths[2] == 1 and depths[3] == 2 and depths[4] == 1
    assert depths[5] >= 1 and depths[6] >= 1


def test_regex_types_use_explicit_type_or_4x_default():
    rules = [
        rule(1, "match"),                 # default osmatch
        rule(2, "regex"),                 # default osregex
        rule(3, "field", type="pcre2"),   # explicit
        rule(4, "action"),                # default unclear in the 4.x doc
        rule(5, "srcip", "decoded_as"),   # no regex type at all
    ]
    assert regex_types(rules) == {"osmatch": 1, "osregex": 1, "pcre2": 1, "unclear default": 1}
    assert regex_types(rules, {"field"}) == {"pcre2": 1}


def test_scope_lines():
    lines = scope_lines([rule(1, "match"), rule(2, if_sid=[1]), rule(3, "field", if_sid=[2])])
    text = "\n".join(lines)
    assert "rules: 3" in text
    assert "rules with if_sid: 2" in text
    assert "max if_sid chain depth: 2" in text
    assert "if_sid parent ids not found in these files: 0" in text
    assert "rules using <match>/<regex> at all: 1" in text
