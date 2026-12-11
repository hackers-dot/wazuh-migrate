"""Tests for the 4.x pattern translator. Every expectation follows docs/wazuh5-format-notes.md section 8.

Most cases use digits and punctuation on purpose: any letter in an osmatch/osregex pattern adds the
"case sensitivity not documented" blocker, which has its own tests.
"""

import re

import pytest

from wazuh_migrate.patterns import (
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


# (type, 4.x value, part of the expected blocking reason)
BLOCKING_CASES = [
    ("osmatch", "", "empty pattern"),
    ("pcre2", "", "empty pattern"),
    ("osmatch", "1!2", "'!' in osmatch"),
    ("osmatch", r"1\|2", "backslash in osmatch"),
    ("osregex", "0+", "'+' after something that is not a backslash class"),
    ("osregex", r"\(*", "'*' after something that is not a backslash class"),
    ("osregex", "(1)+", "'+' after something that is not a backslash class"),
    ("osregex", "(1|2)", "alternation inside a group"),
    ("osregex", "((1))", "nested groups"),
    ("osregex", "(1", "'(' without ')'"),
    ("osregex", "1)", "')' without '('"),
    ("osregex", "1^2", "'^' not at the start"),
    ("osmatch", "1^2", "'^' not at the start"),
    ("osregex", "1$2", "'$' not at the end"),
    ("osmatch", "1||2", "empty alternative"),
    ("osmatch", "1|", "empty alternative"),
    ("osmatch", "1| 2", "space next to '|'"),
    ("osmatch", "1 |2", "space next to '|'"),
    ("osregex", r"\-1", r"escape \- is not documented"),
    ("osregex", r"\x3C", r"escape \x is not documented"),
    ("osregex", "1\\", "lone backslash"),
    ("osregex", r"\d*\d", r"\d* can also match what follows it"),
    ("osregex", r"\w+@1", r"\w+ can also match what follows it"),     # \w includes @
    ("osregex", r"\p*\d*\s*\w*:", r"\p* can also match"),             # the doc's own example
    ("osregex", r"\d+\s*\d", r"\d+ can also match"),                  # looks past optional \s*
    ("osregex", r"\d+\.\d+", r"\d+ can also match"),                  # \. is ANY char
    (None, "1", "pattern type None"),
    ("string", "1", "pattern type 'string'"),
    ("pcre2", r"(*UTF)\N{U+202E}", "Python re cannot compile"),
]


@pytest.mark.parametrize("ptype, value, reason", BLOCKING_CASES)
def test_blocking(ptype, value, reason):
    t = translate(ptype, value)
    assert t.kind == BLOCKING
    assert any(reason in b for b in t.blockers), t.blockers


def test_unknown_case_sensitivity_blocks_but_shows_the_translation():
    t = translate("osmatch", "^Failed|^error: PAM: Authentication")
    assert t.kind == BLOCKING
    assert (t.modifier, t.values) == ("startswith", ["Failed", "error: PAM: Authentication"])
    assert t.blockers == ["case sensitivity of osmatch is not documented (verify with wazuh-logtest)"]
    assert translate("osregex", r"\w+").blockers == []  # \w already covers both cases


def test_negate_is_kept():
    t = translate("osmatch", "^4625$", negate=True)
    assert (t.kind, t.modifier, t.values, t.negate) == (MODIFIER, "exact", ["4625"], True)
    assert t.explain() == "osmatch '^4625$' -> NOT exact ['4625']"


def test_blocked_quantifier_stays_visible():
    t = translate("osregex", "^+1")
    assert (t.kind, t.modifier, t.values) == (BLOCKING, "startswith", ["+1"])


def test_explain():
    assert translate("osregex", r"\d+").explain() == r"osregex '\\d+' -> re '[0-9]+'"
    assert translate(None, "x").explain().startswith("None 'x' -> (no translation)  BLOCKED: ")


def test_translate_condition_uses_tag_default_and_attributes():
    assert translate_condition("match", {}, "^1").pattern_type == "osmatch"
    assert translate_condition("field", {}, "^1").pattern_type == "osregex"
    t = translate_condition("field", {"type": "pcre2", "negate": "yes"}, "^1")
    assert (t.pattern_type, t.negate) == ("pcre2", True)


def test_pattern_report():
    lines = pattern_report([("match", {}, "^1"), ("regex", {}, r"\d+"), ("match", {}, "abc"),
                            ("match", {}, "1!2")])
    assert lines[:4] == [
        "patterns: 4", "  modifier: 1", "  regex:    1",
        "  blocking: 2  (blocked only by unknown case sensitivity: 1)",
    ]
    assert any("'!' in osmatch" in line for line in lines)
