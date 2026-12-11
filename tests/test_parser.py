"""Tests for the Wazuh 4.x XML parser."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from wazuh_migrate.cli import summary_line
from wazuh_migrate.parser import parse_rules_file, parse_rules_text, split_list

SAMPLES = Path(__file__).parent.parent / "samples"


@pytest.fixture(scope="module")
def rules():
    """All rules from samples/example_rules.xml, keyed by id."""
    return {r.id: r for r in parse_rules_file(SAMPLES / "example_rules.xml")}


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
    assert r.raw_xml.startswith('<rule id="100100"')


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


def test_frequency_rule_is_unsupported(rules):
    r = rules[100104]
    assert r.options == {"frequency": "8", "timeframe": "120"}
    text = " ".join(r.unsupported)
    assert "frequency/timeframe" in text
    assert "<if_matched_sid>" in text
    assert "<same_source_ip>" in text


def test_two_parent_ids(rules):
    assert rules[100105].if_sid == [100100, 100103]


def test_two_top_level_groups_and_comments():
    text = """<?xml version="1.0"?>
    <!-- first -->
    <group name="a,"><rule id="1" level="1" noalert="1"><match>x</match></rule></group>
    <!-- second -->
    <group name="b"><rule id="2" level="2"><unknown_tag>y</unknown_tag></rule></group>
    """
    r1, r2 = parse_rules_text(text, "t.xml")
    assert (r1.id, r1.groups, r1.options, r1.unsupported) == (1, ["a"], {"noalert": "1"}, [])
    assert (r2.id, r2.groups) == (2, ["b"])
    assert r2.unsupported == ["<unknown_tag>: not handled yet"]


def test_unknown_rule_attribute_is_reported():
    (r,) = parse_rules_text('<group name="g"><rule id="1" level="1" ignore="60"/></group>')
    assert r.options == {"ignore": "60"}
    assert r.unsupported == ["attribute ignore: not handled yet"]


def test_missing_id_raises():
    with pytest.raises(ValueError, match="missing its id"):
        parse_rules_text('<group name="g"><rule level="1"/></group>')


def test_broken_xml_raises():
    with pytest.raises(ET.ParseError):
        parse_rules_text('<group name="g"><rule id="1" level="1"></group>')


def test_summary_line(rules):
    line = summary_line(rules[100105])
    assert line.startswith("100105  level=3  parents=100100,100103  conditions=0")
