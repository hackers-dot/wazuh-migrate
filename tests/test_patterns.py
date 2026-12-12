"""Tests for the 4.x pattern translator. Every expectation follows docs/wazuh5-format-notes.md section 8.

Facts marked "verified" come from wazuh-logtest on Wazuh 4.14.11 (notes 8.4); the raw oracle results
are replayed in test_oracle_fixture_agrees_with_translator.
"""

import json
import re
from pathlib import Path

import pytest

from siem_rules_upgrade.patterns import (
    BLOCKING, MODIFIER, REGEX, pattern_report, translate, translate_condition,
)

P = r"""[()*+,\-.:;<=>?\[\]!"'#$%&|{}]"""  # the exact \p translation

# (type, 4.x value, expected modifier, expected values)
MODIFIER_CASES = [
    ("osmatch", "12345", "contains", ["12345"]),
    ("osmatch", "^4625$", "exact", ["4625"]),
    ("osmatch", "^4625", "startswith", ["4625"]),
    ("osmatch", "4625$", "endswith", ["4625"]),
    ("osmatch", "^529$|^530$|^4625$", "exact", ["529", "530", "4625"]),
    ("osmatch", "1.2 (3)", "contains", ["1.2 (3)"]),        # nothing but ^ $ | ! is special
    ("osregex", "^56$", "exact", ["56"]),
    ("osregex", "9|10", "contains", ["9", "10"]),            # unanchored: also matches "1999"
    ("osregex", "1.2", "contains", ["1.2"]),                 # "." is a LITERAL dot in OS_Regex
    ("osregex", r"1\|2", "contains", ["1|2"]),               # escaped | is a literal
    ("osregex", r"\$100", "contains", ["$100"]),
    ("osregex", r"^1\(2\)$", "exact", ["1(2)"]),
    ("osregex", r"\<1", "contains", ["<1"]),                 # \< is the documented escape for <
    ("osregex", "[1]{2}", "contains", ["[1]{2}"]),           # derived: not special in OS_Regex
]


@pytest.mark.parametrize("ptype, value, modifier, values", MODIFIER_CASES)
def test_modifier_form(ptype, value, modifier, values):
    t = translate(ptype, value)
    assert (t.kind, t.modifier, t.values, t.blockers) == (MODIFIER, modifier, values, [])
    assert t.original == value


# (type, 4.x value, expected PCRE, strings that must match, strings that must not match)
REGEX_CASES = [
    ("osregex", r"\d+-\d+", "[0-9]+-[0-9]+", ["10-20", "x1-2"], ["10 20", "10-"]),
    ("osregex", r"\.+", r"[\s\S]+", ["x", "\n", "."], [""]),          # \. = ANY character
    ("osregex", r"1\.2", r"1[\s\S]2", ["1x2", "1.2", "1 2"], ["12"]),
    ("osregex", r"\w+ \d", "[A-Za-z0-9@_-]+ [0-9]", ["a-b@c_d 5", "-@ 7"], ["a. 5", "# 5"]),
    ("osregex", r"^\d+$", "^[0-9]+$", ["123"], ["12a", " 12"]),
    ("osregex", r"1\s2", "1[ ]2", ["1 2"], ["1\t2", "12"]),           # \s = ASCII space only
    ("osregex", r"1\t2", r"1\t2", ["1\t2"], ["1 2"]),
    ("osregex", r"^\p+$", f"^{P}+$", ["()*+,-.:;<=>?[]!\"'#$%&|{}"], ["/", "@", "_", "^", "\\"]),
    ("osregex", r"\W", "[^A-Za-z0-9@_-]", ["#", " "], ["@", "-", "_", "a"]),  # @ - _ are \w
    ("osregex", r"^\D+$", "^[^0-9]+$", ["x-y"], ["123", "a1"]),
    ("osregex", r"^\S+$", "^[^ ]+$", ["a\tb"], ["a b"]),
    ("osregex", r"(\d+)\s", "([0-9]+)[ ]", ["12 "], ["12", "12\t"]),
    ("osregex", r"\d+ \d+", "[0-9]+ [0-9]+", ["1 2"], ["1  2", "12"]),
    ("osregex", r"^\d*-", "^[0-9]*-", ["-", "12-"], ["a-"]),
    ("osregex", r"9|^1\d+$", "9|^1[0-9]+$", ["99", "12"], ["21", "1"]),
    ("osmatch", "1*2", r"1\*2", ["1*2"], ["112", "12"]),              # * is literal: no modifier
    ("osmatch", "12|^3$", "12|^3$", ["x12y", "3"], ["33", "1 2"]),    # mixed shapes -> regex
    ("osmatch", "^1?2", r"^1\?2", ["1?2"], ["2", "12"]),
    ("osregex", r"1\\2", r"1\\2", ["1\\2"], ["12"]),               # \ could be a Sigma escape
    ("osregex", "?[1]{2}", r"\?\[1\]\{2\}", ["?[1]{2}"], ["11"]),   # ? could be a Sigma wildcard
    ("pcre2", r"\x3C1@2\x3E", r"\x3C1@2\x3E", ["<1@2>"], ["1@2"]),
    ("pcre2", r"^\d{2,3}$", r"^\d{2,3}$", ["12", "123"], ["1", "1234"]),
]


@pytest.mark.parametrize("ptype, value, pcre, good, bad", REGEX_CASES)
def test_regex_form(ptype, value, pcre, good, bad):
    t = translate(ptype, value)
    assert (t.kind, t.modifier, t.values, t.blockers) == (REGEX, None, [pcre], [])
    rx = re.compile(pcre)
    assert all(rx.search(s) for s in good), good
    assert not any(rx.search(s) for s in bad), bad


def test_pcre2_passes_through_unchanged_and_keeps_its_case_rule():
    t = translate("pcre2", "(?i)POST|GET")
    assert t.kind == REGEX and t.values == ["(?i)POST|GET"]
    assert re.search(t.values[0], "post") and not re.search(t.values[0], "PUT")


# Verified on Wazuh 4.14.11 (notes 8.4): (type, value, kind, modifier, values, negate, ignore case)
VERIFIED_CASES = [
    ("osmatch", "Failed", MODIFIER, "contains", ["Failed"], False, True),          # item 1
    ("osregex", r"^Fail\w+$", REGEX, None, [r"^Fail[A-Za-z0-9@_-]+$"], False, True),
    ("osregex", "0+", MODIFIER, "contains", ["0+"], False, False),                 # item 2
    ("osregex", "(1)+", REGEX, None, [r"(1)\+"], False, False),
    ("osregex", "1^2", MODIFIER, "contains", ["1^2"], False, False),               # item 3
    ("osmatch", "1$2", MODIFIER, "contains", ["1$2"], False, False),
    ("osmatch", r"1\|2", REGEX, None, [r"1\\|2"], False, False),                   # item 6
    ("osmatch", "!12", MODIFIER, "contains", ["12"], True, False),                 # item 7
    ("osmatch", "1!2", MODIFIER, "contains", ["1!2"], False, False),
    ("osmatch", "12|!34", MODIFIER, "contains", ["12", "!34"], False, False),
    ("osmatch", "1| 2", MODIFIER, "contains", ["1", " 2"], False, False),          # item 9
    ("osmatch", "^Deactivating service ", MODIFIER, "startswith", ["Deactivating service "], False, True),
    ("string", "Fail", REGEX, None, ["^Fail$"], False, False),                     # item 10
    ("string", "a.b*", REGEX, None, [r"^a\.b\*$"], False, False),
]


@pytest.mark.parametrize("ptype, value, kind, modifier, values, negate, nocase", VERIFIED_CASES)
def test_verified_behaviour(ptype, value, kind, modifier, values, negate, nocase):
    t = translate(ptype, value)
    assert (t.kind, t.modifier, t.values, t.negate, t.case_insensitive, t.blockers) == (
        kind, modifier, values, negate, nocase, [])


# (type, 4.x value, part of the expected blocking reason)
BLOCKING_CASES = [
    ("osmatch", "", "matches every value (verified"),                                   # item 8
    ("osregex", "", "matches every value (verified"),
    ("osmatch", "1||2", "matches every value (verified"),
    ("osmatch", "1|", "matches every value (verified"),
    ("pcre2", "", "not verified for this type"),
    ("osregex", r"\(*", "'*' after something that is not a backslash class"),          # item 2
    ("osregex", "0*", "'*' after something that is not a backslash class"),
    ("osregex", r"\(+", "'+' after something that is not a backslash class"),
    ("osregex", "^+1", "'+' after something that is not a backslash class"),
    ("osregex", "(1|2)", "alternation inside a group: Wazuh 4.14.11 rejects"),          # item 5
    ("osregex", "((1))", "nested groups: Wazuh 4.14.11 rejects"),
    ("osregex", r"\-1", r"escape \- is not in the OS_Regex tables: Wazuh 4.14.11 rejects"),  # 6
    ("osregex", r"\x3C", r"escape \x is not in the OS_Regex tables: Wazuh 4.14.11 rejects"),
    ("osregex", "(1", "'(' without ')'"),
    ("osregex", "1)", "')' without '('"),
    ("osregex", "1\\", "lone backslash"),
    ("osmatch", "!^12", "leading '!' followed by ^, $, | or nothing"),                  # item 7
    ("osmatch", "!", "leading '!' followed by ^, $, | or nothing"),
    ("osregex", r"\d*\d", r"\d* can also match what follows it"),                      # item 4
    ("osregex", r"\w+@1", r"\w+ can also match what follows it"),     # \w includes @
    ("osregex", r"\p*\d*\s*\w*:", r"\p* can also match"),             # the doc's own example
    ("osregex", r"\d+\s*\d", r"\d+ can also match"),                  # looks past optional \s*
    ("osregex", r"\d+\.\d+", r"\d+ can also match"),                  # \. is ANY char
    (None, "1", "pattern type None"),
    ("pcre2", r"(*UTF)\N{U+202E}", "Python re cannot compile"),
]


@pytest.mark.parametrize("ptype, value, reason", BLOCKING_CASES)
def test_blocking(ptype, value, reason):
    t = translate(ptype, value)
    assert t.kind == BLOCKING
    assert any(reason in b for b in t.blockers), t.blockers


def test_leading_bang_with_negate_attribute_is_blocked():
    t = translate("osmatch", "!12", negate=True)
    assert t.kind == BLOCKING and "negate=\"yes\": not verified" in t.blockers[0]


def test_case_insensitive_only_when_a_letter_is_present():
    t = translate("osmatch", "^Failed|^error: PAM: Authentication")
    assert (t.kind, t.modifier, t.values, t.case_insensitive) == (
        MODIFIER, "startswith", ["Failed", "error: PAM: Authentication"], True)
    assert t.matches("FAILED password") and not t.matches("x Failed")
    assert translate("osregex", r"\w+").case_insensitive is False  # \w covers both cases


def test_negate_is_kept():
    t = translate("osmatch", "^4625$", negate=True)
    assert (t.kind, t.modifier, t.values, t.negate) == (MODIFIER, "exact", ["4625"], True)
    assert t.explain() == "osmatch '^4625$' -> NOT exact ['4625']"
    assert t.matches("1") and not t.matches("4625")


def test_matches_needs_a_translation():
    with pytest.raises(ValueError):
        translate(None, "x").matches("x")


def test_explain():
    assert translate("osregex", r"\d+").explain() == r"osregex '\\d+' -> re '[0-9]+'"
    assert translate("osregex", r"a\d").explain() == r"osregex 'a\\d' -> re|i 'a[0-9]'"
    assert translate(None, "x").explain().startswith("None 'x' -> (no translation)  BLOCKED: ")


def test_translate_condition_uses_tag_default_and_attributes():
    assert translate_condition("match", {}, "^1").pattern_type == "osmatch"
    assert translate_condition("field", {}, "^1").pattern_type == "osregex"
    assert translate_condition("action", {}, "1").pattern_type == "string"
    t = translate_condition("field", {"type": "pcre2", "negate": "yes"}, "^1")
    assert (t.pattern_type, t.negate) == ("pcre2", True)


def test_pattern_report():
    lines = pattern_report([("match", {}, "^1"), ("regex", {}, r"\d+"), ("match", {}, "abc"),
                            ("match", {}, "")])
    assert lines[:4] == ["patterns: 4", "  modifier: 2", "  regex:    1", "  blocking: 1"]
    assert any("matches every value" in line for line in lines)


FIXTURE = Path(__file__).parent / "fixtures" / "oracle_wazuh_4.14.11.json"
TAG_TYPE = {"match": "osmatch", "regex": "osregex", "field": "osregex", "action": "string"}


def test_oracle_fixture_agrees_with_translator():
    """Every saved wazuh-logtest result must agree with our translation, unless we block it.

    Item 11 experiments are skipped: they test a negated or absent field (the string is put in
    another JSON key), which is a converter question, not a pattern question.
    """
    experiments = json.loads(FIXTURE.read_text(encoding="utf-8"))
    checked = 0
    for exp in experiments:
        t = translate(exp["pattern_type"] or TAG_TYPE[exp["tag"]], exp["pattern"], exp["negate"])
        if t.kind == BLOCKING or exp["name"].startswith("11 "):
            continue
        for text, verdict in exp["results"].items():
            assert verdict != "inconclusive", (exp["name"], text)
            assert t.matches(text) == (verdict == "match"), (exp["name"], text, t.explain())
            checked += 1
    assert checked >= 120
