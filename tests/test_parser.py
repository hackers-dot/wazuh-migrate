"""Tests for the Wazuh 4.x XML parser."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from wazuh_migrate.cli import summary_line
from wazuh_migrate.models import BLOCKING, NOTE, Unsupported
from wazuh_migrate.parser import (
    escape_stray_lt, keep_entities_literal, parse_path, parse_rules_file, parse_rules_text, split_list,
    stray_texts, substitute_variables,
)

SAMPLES = Path(__file__).parent.parent / "samples"


def one_rule(rule_xml: str):
    """Parse a single rule wrapped in a group, and return it."""
    result = parse_rules_text(f'<group name="g">{rule_xml}</group>')
    assert result.errors == [] and len(result.rules) == 1
    return result.rules[0]


@pytest.fixture(scope="module")
def rules():
    """All rules from samples/example_rules.xml, keyed by id."""
    result = parse_rules_file(SAMPLES / "example_rules.xml")
    assert result.errors == [] and result.warnings == []
    return {r.id: r for r in result.rules}


# --- sample file -----------------------------------------------------------------------------

def test_split_list_drops_empty_items():
    assert split_list("a,, b c,") == ["a", "b", "c"]
    assert split_list(None) == []


def test_all_six_rules_parsed(rules):
    assert sorted(rules) == [100100, 100101, 100102, 100103, 100104, 100105]
    assert all(r.source_file.endswith("example_rules.xml") for r in rules.values())


def test_if_sid_and_srcip(rules):
    r = rules[100100]
    assert r.level == 7
    assert r.if_sid == [5716]
    assert [(c.kind, c.value) for c in r.conditions] == [("srcip", "192.168.50.10")]
    assert r.description == "SSH login failure from the lab jump host."
    assert r.unsupported == []


def test_match_mitre_and_groups(rules):
    r = rules[100101]
    assert r.conditions[0].kind == "match"
    assert r.conditions[0].value == "nc -e /bin/sh"
    assert r.mitre_ids == ["T1059.004"]
    assert r.groups == ["example", "ssh", "reverse_shell", "attack"]


def test_field_with_pcre2(rules):
    c = rules[100102].conditions[0]
    assert c.kind == "field"
    assert c.name == "win.eventdata.commandLine"
    assert c.attributes == {"type": "pcre2"}
    assert c.value.startswith("(?i)powershell")
    assert rules[100102].if_group == ["sysmon_event1"]


def test_negate(rules):
    c = rules[100103].conditions[0]
    assert c.attributes == {"negate": "yes"}
    assert c.name is None


def test_frequency_rule_is_blocking(rules):
    r = rules[100104]
    assert r.options == {"frequency": "8", "timeframe": "120"}
    assert all(u.severity == BLOCKING for u in r.unsupported)
    text = " ".join(u.reason for u in r.unsupported)
    assert "frequency/timeframe" in text
    assert "<if_matched_sid>" in text
    assert "<same_source_ip>" in text
    assert r.has_blocking()


def test_two_parent_ids(rules):
    assert rules[100105].if_sid == [100100, 100103]


def test_summary_line(rules):
    line = summary_line(rules[100105])
    assert line.startswith("100105  level=3  parents=100100,100103  conditions=0")
    assert "[blocking] frequency/timeframe" in summary_line(rules[100104])


# --- structure, errors, variables ------------------------------------------------------------

def test_two_top_level_groups_and_comments():
    text = """<?xml version="1.0"?>
    <!-- first -->
    <group name="a,"><rule id="1" level="1" noalert="1"><match>x</match></rule></group>
    <!-- second -->
    <group name="b"><rule id="2" level="2"><unknown_tag>y</unknown_tag></rule></group>
    """
    result = parse_rules_text(text, "t.xml")
    assert result.errors == [] and result.warnings == []
    r1, r2 = result.rules
    assert (r1.id, r1.groups, r1.options, r1.unsupported) == (1, ["a"], {"noalert": "1"}, [])
    assert (r2.id, r2.groups) == (2, ["b"])
    assert r2.unsupported == [Unsupported("<unknown_tag>: not handled yet", BLOCKING)]


def test_bad_rules_become_errors_and_parsing_continues():
    text = """<group name="g">
      <rule level="1"/>
      <rule id="5" level="high"/>
      <rule id="6" level="1"><if_sid>abc</if_sid></rule>
      <rule id="7" level="2"/>
    </group>"""
    result = parse_rules_text(text, "bad.xml")
    assert [r.id for r in result.rules] == [7]
    errors = result.errors
    assert [(e.source_file, e.rule_id) for e in errors] == [
        ("bad.xml", None), ("bad.xml", "5"), ("bad.xml", "6")
    ]
    assert "missing its id" in errors[0].reason
    assert "level 'high' is not a number" in errors[1].reason
    assert "if_sid 'abc' is not a number" in errors[2].reason


def test_defined_variable_is_substituted():
    result = parse_rules_text("""<var name="BAD_USER">root</var>
    <group name="g"><rule id="1" level="1"><user>$BAD_USER</user></rule></group>""")
    (r,) = result.rules
    assert r.conditions[0].value == "root"
    assert r.unsupported == []


def test_two_variables_in_one_value():
    # the regex end anchor "$" is left alone
    assert substitute_variables("^$A|$B_2$", {"A": "foo", "B_2": "bar"}) == ("^foo|bar$", [])


def test_undefined_variable_is_blocking():
    r = one_rule('<rule id="1" level="1"><match>$NOPE</match></rule>')
    assert r.conditions[0].value == "$NOPE"
    assert r.unsupported == [Unsupported("<match>: undefined variable $NOPE", BLOCKING)]


def test_escaped_dollar_is_not_a_variable():
    r = one_rule(r'<rule id="1" level="1"><regex>\s+(\$true|1)</regex></rule>')
    assert r.conditions[0].value == r"\s+(\$true|1)"
    assert r.unsupported == []


def test_parse_path_folder_keeps_going_after_broken_file(tmp_path):
    (tmp_path / "a.xml").write_text('<group name="g"><rule id="1" level="1"/></group>')
    (tmp_path / "b.xml").write_text("<group><rule")
    (tmp_path / "notes.txt").write_text("ignored")
    result = parse_path(tmp_path)
    assert [f.name for f in result.files] == ["a.xml", "b.xml"]
    assert [r.id for r in result.rules] == [1]
    assert len(result.errors) == 1 and result.errors[0].rule_id is None
    assert result.errors[0].source_file.endswith("b.xml")


# --- severity --------------------------------------------------------------------------------

def test_output_only_items_are_notes():
    r = one_rule("""<rule id="1" level="3" ignore="60">
        <match>x</match>
        <options>no_full_log</options>
        <options>no_log</options>
        <info type="link">https://example.org/advisory</info>
        <info>plain note</info>
    </rule>""")
    assert {u.severity for u in r.unsupported} == {NOTE}
    assert len(r.unsupported) == 5
    assert not r.has_blocking()
    assert r.info == [("link", "https://example.org/advisory"), (None, "plain note")]


def test_unknown_option_and_attribute_are_blocking():
    r = one_rule('<rule id="1" level="3" overwrite="yes"><options>made_up</options></rule>')
    assert [u.severity for u in r.unsupported] == [BLOCKING, BLOCKING]


@pytest.mark.parametrize("tag", ["list", "if_fts", "if_matched_group", "same_field", "different_url"])
def test_detection_tags_are_blocking(tag):
    r = one_rule(f'<rule id="1" level="3"><{tag}>x</{tag}></rule>')
    assert r.unsupported[0].severity == BLOCKING


# --- raw_xml and stray text ------------------------------------------------------------------

def test_raw_xml_is_original_text():
    original = '<rule id="1" level="1">\n  <!-- keep me -->\n  <match>a &amp; b</match>\n</rule>'
    text = f'<group name="g"><!-- <rule id="9" level="1"/> -->{original},</group>'
    result = parse_rules_text(text)
    assert result.rules[0].raw_xml == original
    assert [w.reason for w in result.warnings] == ["stray text ',' ignored"]


def test_stray_texts():
    elem = ET.fromstring("<a> x <b/> <c/>y</a>")
    assert stray_texts(elem) == ["x", "y"]


def test_stray_text_inside_rule_is_blocking():
    r = one_rule('<rule id="1" level="1">oops<match>x</match></rule>')
    assert r.unsupported == [Unsupported("stray text 'oops' inside rule ignored", BLOCKING)]


# --- lenient mode ----------------------------------------------------------------------------

def test_escape_stray_lt():
    assert escape_stray_lt(r"\<\w+ a < b <ok/> </x> <!-- --> <?p?>") == (
        r"\&lt;\w+ a &lt; b <ok/> </x> <!-- --> <?p?>", 2
    )


def test_lenient_mode_pcre2_regex(tmp_path):
    rule = (
        '<rule id="1" level="5">\n'
        r'    <regex type="pcre2">Set-.+Url.+\<\w+.*\>.*?\<\/\w+\></regex>'
        "\n</rule>"
    )
    path = tmp_path / "lenient.xml"
    path.write_text(f'<group name="g">\n{rule}\n</group>\n', encoding="utf-8")
    before = path.read_bytes()

    result = parse_rules_file(path)

    assert path.read_bytes() == before  # file on disk untouched
    assert result.errors == []
    (r,) = result.rules
    assert r.conditions[0].value == r"Set-.+Url.+\<\w+.*\>.*?\<\/\w+\>"
    assert r.raw_xml == rule  # original text, not the escaped one
    (w,) = result.warnings
    assert w.rule_id is None and "lenient mode" in w.reason and "2 '<'" in w.reason


def test_lenient_mode_bare_less_than():
    result = parse_rules_text('<group name="g"><rule id="1" level="1"><match>a < b</match></rule></group>')
    assert result.rules[0].conditions[0].value == "a < b"
    assert len(result.warnings) == 1


def test_broken_xml_still_raises_strict_error():
    with pytest.raises(ET.ParseError, match="mismatched tag"):
        parse_rules_text('<group name="g"><rule id="1" level="1"></group>')


# --- repeated tags and entities (Wazuh 4.x behaviour) ----------------------------------------

def test_repeated_match_is_concatenated_with_last_attributes():
    r = one_rule("""<rule id="1" level="1">
        <match type="pcre2">foo</match>
        <srcip>10.0.0.1</srcip>
        <match negate="yes">bar</match>
    </rule>""")
    assert [(c.kind, c.value, c.attributes) for c in r.conditions] == [
        ("match", "foobar", {"negate": "yes"}),  # attributes of the LAST tag only
        ("srcip", "10.0.0.1", {}),
    ]
    assert r.unsupported == [Unsupported("<match> repeated: values concatenated as Wazuh 4.x does", NOTE)]


def test_repeated_regex_is_concatenated():
    r = one_rule(r'<rule id="1" level="1"><regex>^a\d+</regex><regex>b$</regex></rule>')
    assert [(c.kind, c.value) for c in r.conditions] == [("regex", r"^a\d+b$")]


def test_repeated_field_stays_separate_and():
    r = one_rule('<rule id="1" level="1"><field name="a">x</field><field name="b">y</field></rule>')
    assert [(c.name, c.value) for c in r.conditions] == [("a", "x"), ("b", "y")]
    assert r.unsupported == []


def test_repeated_description_is_concatenated():
    r = one_rule('<rule id="1" level="1"><description>a </description><description>b</description></rule>')
    assert r.description == "ab"  # each text is stripped first


def test_entity_is_kept_literally_with_note():
    r = one_rule('<rule id="1" level="1"><match>a &amp; b</match></rule>')
    assert r.conditions[0].value == "a &amp; b"
    assert r.unsupported == [
        Unsupported("<match>: &amp; kept literally (Wazuh 4.x does not decode entities)", NOTE)
    ]


def test_numeric_entity_and_bare_ampersand():
    r = one_rule('<rule id="1" level="1"><regex>x&#60;y</regex><user>a&b</user></rule>')
    assert [c.value for c in r.conditions] == ["x&#60;y", "a&b"]
    assert [u.severity for u in r.unsupported] == [NOTE]  # only the real entity gets a note


def test_keep_entities_literal():
    assert keep_entities_literal("a &amp; b & c") == "a &amp;amp; b &amp; c"


def test_condition_value_keeps_edge_spaces():
    # Wazuh keeps spaces at the edges of a pattern (verified on 4.14.11, notes 8.4 item 9).
    r = one_rule('<rule id="1" level="1"><match>^Stopping job </match><regex> \\d</regex></rule>')
    assert [c.value for c in r.conditions] == ["^Stopping job ", " \\d"]
    assert r.unsupported == []


def test_edge_whitespace_that_is_not_verified_is_blocking():
    r = one_rule('<rule id="1" level="1"><match>\n  x\n</match><srcip> 1.1.1.1</srcip></rule>')
    assert [u.reason for u in r.unsupported] == [
        "<match>: tab or newline at the edge of the value: not verified",
        "<srcip>: space at the edge of the value: only verified for pattern tags",
    ]
