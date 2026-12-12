"""Tests for the converter. Every rule set here is written by us (no Wazuh files)."""

import json
import os
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from siem_rules_upgrade.cli import app
from siem_rules_upgrade.convert import (
    CONVERTED, LEVEL0, NEEDS_REVIEW, NOT_CONVERTED, INTEGRATION, Context, convert_rule, integration_title,
    load_level_map, load_mitre, load_product_map, rule_uuid, sigma_match, write_output,
)
from siem_rules_upgrade.fieldmap import load_field_map
from siem_rules_upgrade.flatten import build_index, flatten_all
from siem_rules_upgrade.parser import parse_rules_text
from siem_rules_upgrade.patterns import translate

ROOT = Path(__file__).parent.parent
GOLDEN = Path(__file__).parent / "golden" / "example_rules"
FIXTURE_RULESET = Path(__file__).parent / "fixtures" / "ruleset_example"


def convert(xml: str, product: str | None = "My integration", wcs: set | None = None,
            product_map: dict | None = None, auto: bool = False, mitre: dict | None = None) -> dict:
    """Parse rules in one group, convert all of them, return {rule id: Result}."""
    rules = parse_rules_text(f'<group name="t">{xml}</group>', "test.xml").rules
    index, _ = build_index(rules, [])
    ctx = Context(load_field_map(), load_level_map(), product, wcs, product_map, auto, mitre)
    return {f.rule.id: convert_rule(f, ctx) for f in flatten_all(rules, index)}


def field(name: str, value: str, extra: str = "") -> str:
    """A <field> tag."""
    return f'<field name="{name}"{extra}>{value}</field>'


# Outside the f-strings: Python 3.11 allows no backslash inside an f-string's {...}.
NEGATE = ' negate="yes"'
IMAGE = "win.eventdata.image"
CMD = "win.eventdata.commandLine"
PARENT = "win.eventdata.parentImage"


# --- statuses ---------------------------------------------------------------------------------

def test_converted_when_everything_is_known():
    r = convert(f'<rule id="1" level="12">{field(IMAGE, "^7z.exe$")}<description>x</description></rule>')[1]
    assert (r.status, r.reasons, r.todo) == (CONVERTED, [], [])
    assert r.sigma["detection"] == {"selection_1": {"process.executable|re|i": r"^7z\.exe$"},
                                    "condition": "selection_1"}
    assert r.sigma["logsource"] == {"product": "My integration"}
    assert r.sigma["level"] == "high"


def test_needs_review_without_product():
    r = convert(f'<rule id="1" level="3">{field(IMAGE, "^1$")}<description>x</description></rule>',
                product=None)[1]
    assert r.status == NEEDS_REVIEW
    assert r.sigma["logsource"] == {"product": "TODO"}
    assert r.todo[0].startswith("logsource.product: set it")


def test_not_converted_free_text():
    r = convert('<rule id="1" level="3"><match>boom</match><description>x</description></rule>')[1]
    assert r.status == NOT_CONVERTED and r.sigma is None
    assert r.reasons[0].startswith("[1] <match> 'boom': free-text <match> on the raw log")


def test_not_converted_level_0():
    r = convert(f'<rule id="1" level="0">{field(IMAGE, "^1$")}</rule>')[1]
    assert r.status == NOT_CONVERTED and r.reasons == [LEVEL0]


def test_not_converted_unknown_field_and_blocking_pattern():
    r = convert(f'<rule id="1" level="3">{field("win.eventdata.hashes", "x")}</rule>'
                f'<rule id="2" level="3">{field(IMAGE, "(1|2)")}</rule>')
    assert "no WCS field for 4.x field 'win.eventdata.hashes'" in r[1].reasons[0]
    assert "alternation inside a group: Wazuh 4.14.11 rejects" in r[2].reasons[0]


def test_not_converted_missing_parent_and_inherited_blocking():
    r = convert(f'<rule id="1" level="3"><if_sid>99</if_sid>{field(IMAGE, "^1$")}</rule>'
                f'<rule id="2" level="3" frequency="2" timeframe="9">{field(IMAGE, "^1$")}</rule>'
                f'<rule id="3" level="3"><if_sid>2</if_sid></rule>')
    assert r[1].reasons == ["rule 1: parent 99 not found"]
    assert r[3].reasons == ["ancestor 2: frequency/timeframe: event correlation not supported yet"]


# --- selections and filters -------------------------------------------------------------------

def test_two_parents_give_two_selections_or():
    r = convert(f'<rule id="1" level="3">{field(IMAGE, "^1$")}</rule>'
                f'<rule id="2" level="3">{field(IMAGE, "^2$")}</rule>'
                f'<rule id="3" level="3"><if_sid>1, 2</if_sid>{field(CMD, "^3$")}</rule>')[3]
    assert r.sigma["detection"] == {
        "selection_1": {"process.executable": "1", "process.command_line": "3"},
        "selection_2": {"process.executable": "2", "process.command_line": "3"},
        "condition": "selection_1 or selection_2",
    }


def test_negated_field_becomes_filter_with_exists_check():
    r = convert(f'<rule id="1" level="3">{field(IMAGE, "^1$")}{field(PARENT, "^2$", NEGATE)}'
                '<description>x</description></rule>')[1]
    assert r.sigma["detection"] == {
        "selection_1": {"process.executable": "1", "process.parent.executable|exists": True},
        "filter_1": {"process.parent.executable": "2"},
        "condition": "selection_1 and not filter_1",
    }
    assert r.status == CONVERTED


def test_negate_on_static_field_needs_review():
    r = convert('<rule id="1" level="3"><srcip negate="yes">10.0.0.1</srcip></rule>')[1]
    assert r.sigma["detection"]["filter_1"] == {"source.ip": "10.0.0.1"}
    assert any("only verified for <field>" in t for t in r.todo)


def test_same_field_twice_in_one_path_uses_a_second_selection():
    r = convert(f'<rule id="1" level="3">{field(IMAGE, "^1$")}</rule>'
                f'<rule id="2" level="3"><if_sid>1</if_sid>{field(IMAGE, "^2$")}</rule>')[2]
    assert r.sigma["detection"] == {
        "selection_1": {"process.executable": "1"}, "selection_1_2": {"process.executable": "2"},
        "condition": "selection_1 and selection_1_2",
    }


def test_decoded_as_is_a_todo_not_a_condition():
    r = convert('<rule id="1" level="0"><decoded_as>app</decoded_as></rule>'
                f'<rule id="2" level="3"><if_sid>1</if_sid>{field(IMAGE, "^1$")}</rule>')[2]
    assert r.status == NEEDS_REVIEW
    assert r.sigma["detection"]["selection_1"] == {"process.executable": "1"}
    assert r.todo[0].startswith("[1] <decoded_as> 'app': no official Wazuh 5 integration title")


def test_rule_with_only_decoded_as_has_nothing_to_detect():
    r = convert('<rule id="1" level="3"><decoded_as>app</decoded_as></rule>')[1]
    assert r.reasons == ["path 1: no condition left to put in a selection"]


def test_ambiguous_field_uses_first_candidate_and_needs_review():
    r = convert('<rule id="1" level="3"><url>^1$</url></rule>')[1]
    assert r.sigma["detection"]["selection_1"] == {"url.original": "1"}
    assert any("several WCS candidates (url.original, url.full)" in t for t in r.todo)


def test_ip_and_cidr():
    r = convert('<rule id="1" level="3"><srcip>10.0.0.0/8</srcip><dstip>10.0.0.1</dstip></rule>'
                '<rule id="2" level="3"><srcip>!10.0.0.1</srcip></rule>')
    assert r[1].sigma["detection"]["selection_1"] == {"source.ip|cidr": "10.0.0.0/8",
                                                      "destination.ip": "10.0.0.1"}
    assert "not a plain IP address or CIDR network" in r[2].reasons[0]


# --- patterns -> Sigma values -----------------------------------------------------------------

@pytest.mark.parametrize("ptype, value, expected", [
    ("osmatch", "^4625$", ("", "4625", None)),
    ("osmatch", "^1|^2", ("|startswith", ["1", "2"], None)),
    ("osmatch", "Failed", ("|re|i", "Failed", None)),                  # letters: documented re|i
    ("osmatch", "^a.b$|^c", ("|re|i", r"^a\.b$|^c", None)),
    ("osregex", r"^\d+ x", ("|re|i", "^[0-9]+ x", None)),
    ("pcre2", r"(?i)^ab+", ("|re|i", "^ab+", None)),                   # leading (?i) -> |i flag
    ("pcre2", r"^\d+$", ("|re", r"^\d+$", None)),                      # no letters: case irrelevant
])
def test_sigma_match(ptype, value, expected):
    assert sigma_match(translate(ptype, value)) == expected


def test_case_sensitive_regex_with_letters_needs_review():
    suffix, value, todo = sigma_match(translate("pcre2", "^Ab"))
    assert (suffix, value) == ("|re", "^Ab") and "case-sensitive regex" in todo
    assert sigma_match(translate("string", "Fail"))[2] is not None  # <action> default is case-sensitive


# --- metadata ---------------------------------------------------------------------------------

# A tiny ATT&CK lookup in the shape of data/mitre_attack.json (names written by us for the test).
MITRE = {"attack_version": "1.0",
         "tactics": {"TA0002": "Execution", "TA0011": "Command and Control"},
         "techniques": {"T1059": {"name": "Interpreter", "tactics": ["TA0002"]},
                        "T1059.004": {"name": "Unix Shell", "tactics": ["TA0002"], "parent": "T1059"},
                        "T1105": {"name": "Tool Transfer", "tactics": ["TA0011"]}}}


def test_mitre_names_and_tactics_from_attack_data():
    r = convert('<rule id="1" level="3"><srcip>1.1.1.1</srcip><description>x</description>'
                '<mitre><id>T1059.004</id><id>T1105</id></mitre></rule>', mitre=MITRE)[1]
    assert r.sigma["mitre"] == {
        "tactic": {"id": ["TA0002", "TA0011"], "name": ["Execution", "Command and Control"]},
        "technique": {"id": ["T1059", "T1105"], "name": ["Interpreter", "Tool Transfer"]},
        "subtechnique": {"id": ["T1059.004"], "name": ["Unix Shell"]}}
    assert r.status == CONVERTED, r.todo
    assert any(n.startswith("mitre names and tactics from MITRE ATT&CK 1.0") for n in r.notes)


def test_unknown_mitre_id_stays_a_todo():
    r = convert('<rule id="1" level="3"><srcip>1.1.1.1</srcip><description>x</description>'
                '<mitre><id>T1105</id><id>T9999</id></mitre></rule>', mitre=MITRE)[1]
    assert r.sigma["mitre"]["technique"] == {"id": ["T1105", "T9999"], "name": ["Tool Transfer", "TODO"]}
    assert r.sigma["mitre"]["tactic"]["id"] == ["TA0011"]
    assert r.status == NEEDS_REVIEW
    assert r.todo == ["mitre: not in ATT&CK 1.0 (revoked, deprecated or mistyped; name written as "
                      "TODO): T9999"]


def test_bundled_mitre_data_has_attribution_and_version():
    m = load_mitre()
    assert m["attack_version"] and "The MITRE Corporation" in m["attribution"]
    assert "reproduce MITRE's copyright designation" in m["license"]
    assert m["techniques"]["T1110.001"]["parent"] == "T1110"
    assert all(t in m["tactics"] for e in m["techniques"].values() for t in e["tactics"])


def test_metadata_mitre_groups_notes():
    r = convert('<rule id="7" level="3"><if_sid>8</if_sid><description>t $(srcip)</description>'
                '<mitre><id>T1059.004</id><id>T1105</id></mitre><group>pci_dss_10.2.4,custom,</group>'
                '</rule><rule id="8" level="3"><srcip>1.1.1.1</srcip></rule>')[7]
    assert r.sigma["metadata"] == {"title": "t $(srcip)",
                                   "description": "Converted from Wazuh 4.x rule 7 by siem-rules-upgrade"}
    assert r.sigma["mitre"]["technique"] == {"id": ["T1059", "T1105"], "name": ["TODO", "TODO"]}
    assert any(t.startswith("mitre: not in the bundled ATT&CK data") for t in r.todo)
    assert any(t.startswith("metadata.title: replace each $(field)") for t in r.todo)
    assert any(t.endswith("pci_dss_10.2.4") for t in r.todo)
    assert any(n == "4.x groups not converted: t, custom" for n in r.notes)
    assert any(n.startswith("one event may now create two findings") for n in r.notes)
    assert any(n.startswith("mitre: the rules page uses") for n in r.notes)


def test_wcs_fields_check():
    xml = (f'<rule id="1" level="3">{field(IMAGE, "^1$")}{field(PARENT, "^2$", NEGATE)}'
           '<description>x</description></rule>')
    assert convert(xml, wcs={"process.executable", "process.parent.executable"})[1].status == CONVERTED
    r = convert(xml, wcs={"process.executable"})[1]
    assert r.todo == ["WCS fields not in your fields.csv: process.parent.executable"]


def test_rule_uuid_is_deterministic_and_ignores_the_folder():
    assert rule_uuid("a/local_rules.xml", 1) == rule_uuid("b/local_rules.xml", 1)
    assert rule_uuid("local_rules.xml", 1) != rule_uuid("local_rules.xml", 2)
    assert rule_uuid("x.xml", 1) == "ea66ae7b-de82-5ffd-a37a-3a1bd0a0e3ee"  # must never change


# --- level map --------------------------------------------------------------------------------

def test_bundled_level_map():
    levels = load_level_map()
    assert set(levels) == set(range(17))
    assert (levels[0], levels[3], levels[6], levels[9], levels[13], levels[14], levels[16]) == (
        None, "informational", "low", "medium", "high", "critical", "critical")  # official table


@pytest.mark.parametrize("text, problem", [
    ("0: null\n1: low\n", "exactly the keys 0 to 16"),
    ("\n".join(f"{i}: low" for i in range(16)) + "\n16: severe\n", "values must be one of"),
])
def test_bad_level_map(tmp_path, text, problem):
    path = tmp_path / "levels.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match=problem):
        load_level_map(path)


def test_level_map_override_and_unmapped_level(tmp_path):
    path = tmp_path / "levels.yaml"
    path.write_text("\n".join(f"{i}: critical" for i in range(16)) + "\n16: null\n")
    rules = parse_rules_text(f'<group name="t"><rule id="1" level="3">{field(IMAGE, "^1$")}</rule>'
                             f'<rule id="2" level="16">{field(IMAGE, "^1$")}</rule></group>').rules
    index, _ = build_index(rules, [])
    ctx = Context(load_field_map(), load_level_map(path), "p")
    r1, r2 = (convert_rule(f, ctx) for f in flatten_all(rules, index))
    assert r1.sigma["level"] == "critical"
    assert r2.reasons == ["level 16 has no Wazuh 5 level in the level map"]


# --- product map ------------------------------------------------------------------------------

def test_bundled_product_map():
    pm = load_product_map()
    assert pm["decoded_as"]["sshd"]["title"] == "system-auth"
    assert pm["integration"]["office365"]["title"] == "o365"
    assert all(e["source"].startswith("https://") for rows in pm.values() for e in rows.values())


@pytest.mark.parametrize("text", ["other: {}\n", "decoded_as: {sshd: {title: x, source: http://x}}\n",
                                  "decoded_as: {sshd: {source: https://x}}\n"])
def test_bad_product_map(tmp_path, text):
    path = tmp_path / "p.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match="product map"):
        load_product_map(path)


PM = {"decoded_as": {"app": {"title": "app-int", "source": "https://x"},
                     "app2": {"title": "other-int", "source": "https://y"}}}


CHILD = f'<rule id="2" level="3"><if_sid>1</if_sid>{field(IMAGE, "^1$")}<description>x</description></rule>'


def test_known_decoded_as_becomes_integration_name_in_every_selection():
    xml = ('<rule id="1" level="0"><decoded_as>app</decoded_as></rule>'
           f'<rule id="2" level="3"><if_sid>1</if_sid>{field(IMAGE, "^1$")}{field(IMAGE, "^2$")}'
           '<description>x</description></rule>')
    r = convert(xml, product="Mine", product_map=PM)[2]
    assert r.status == CONVERTED, r.todo
    assert r.sigma["detection"] == {
        "selection_1": {INTEGRATION: "app-int", "process.executable": "1"},
        "selection_1_2": {INTEGRATION: "app-int", "process.executable": "2"},
        "condition": "selection_1 and selection_1_2"}
    assert r.sigma["logsource"] == {"product": "Mine"}  # no --auto-product: product untouched


def test_auto_product_sets_logsource_product():
    xml = '<rule id="1" level="0"><decoded_as>app</decoded_as></rule>' + CHILD
    assert convert(xml, product=None, product_map=PM, auto=True)[2].sigma["logsource"] == {"product": "app-int"}
    assert convert(xml, product=None, product_map=PM)[2].sigma["logsource"] == {"product": "TODO"}
    assert convert(xml, product="Mine", product_map=PM, auto=True)[2].sigma["logsource"] == {"product": "Mine"}


def test_only_decoded_as_matches_whole_integration_with_a_todo():
    r = convert('<rule id="1" level="3"><decoded_as>app</decoded_as><description>x</description></rule>',
                product_map=PM)[1]
    assert r.sigma["detection"] == {"selection_1": {INTEGRATION: "app-int"}, "condition": "selection_1"}
    assert r.status == NEEDS_REVIEW
    assert r.todo == ["path 1: only decoded_as selected these events; the rule now matches every "
                      "event of the 'app-int' integration"]


def test_integration_title_needs_one_known_title_on_every_path():
    rules = ('<rule id="1" level="0"><decoded_as>app</decoded_as></rule>'
             '<rule id="2" level="0"><decoded_as>app2</decoded_as></rule>'
             '<rule id="3" level="0"><decoded_as>unknown</decoded_as></rule>'
             f'<rule id="7" level="0">{field(IMAGE, "^1$")}</rule>'
             f'<rule id="4" level="3"><if_sid>1, 2</if_sid>{field(IMAGE, "^1$")}</rule>'
             f'<rule id="5" level="3"><if_sid>1, 3</if_sid>{field(IMAGE, "^1$")}</rule>'
             f'<rule id="6" level="3">{field(IMAGE, "^1$")}</rule>'
             f'<rule id="8" level="3"><if_sid>1, 7</if_sid>{field(IMAGE, "^1$")}</rule>')
    r = convert(rules, product=None, product_map=PM, auto=True)
    assert [r[i].sigma["logsource"]["product"] for i in (4, 5, 6, 8)] == ["TODO"] * 4
    assert all(INTEGRATION not in str(r[i].sigma["detection"]) for i in (4, 5, 6, 8))
    # rule 4: the path through rule 1 still gets the "events of that index" todo
    assert any("standard 'app-int' integration (https://x)" in t for t in r[4].todo)


def test_integration_title_function():
    rules = parse_rules_text('<group name="t"><rule id="1" level="3"><decoded_as>app</decoded_as>'
                             '</rule></group>', "t.xml").rules
    flat = flatten_all(rules, build_index(rules, [])[0])[0]
    assert integration_title(flat, Context({}, {}, product_map=PM)) == "app-int"
    assert integration_title(flat, Context({}, {})) is None


# --- program_name and the integration field (notes section 9.6) -------------------------------

def test_program_name_is_the_field_process_name():
    r = convert('<rule id="1" level="3"><program_name>^cron$</program_name><description>x</description></rule>')[1]
    assert r.status == CONVERTED, r.todo
    assert r.sigma["detection"]["selection_1"] == {"process.name|re|i": "^cron$"}


PMI = {"integration": {"office365": {"title": "o365", "source": "https://z"}}}


@pytest.mark.parametrize("value", ["office365", "^office365$"])
def test_integration_field_is_translated(value):
    r = convert(f'<rule id="1" level="3">{field("integration", value)}<description>x</description></rule>',
                product_map=PMI)[1]
    assert r.status == CONVERTED, r.todo
    assert r.sigma["detection"]["selection_1"] == {INTEGRATION: "o365"}
    assert any(f"-> {INTEGRATION}: o365 (https://z)" in n for n in r.notes)


def test_negated_integration_field_becomes_a_filter():
    r = convert(f'<rule id="1" level="3">{field("integration", "office365", NEGATE)}'
                f'{field(IMAGE, "^1$")}</rule>', product_map=PMI)[1]
    assert r.sigma["detection"]["filter_1"] == {INTEGRATION: "o365"}
    assert r.sigma["detection"]["condition"] == "selection_1 and not filter_1"


def test_unknown_integration_value_is_needs_review():
    r = convert(f'<rule id="1" level="3">{field("integration", "virustotal")}{field(IMAGE, "^1$")}'
                '<description>x</description></rule>', product_map=PMI)[1]
    assert r.status == NEEDS_REVIEW
    assert r.todo[0].startswith("[1] <field integration> 'virustotal': no official Wazuh 5 integration")
    assert INTEGRATION not in r.sigma["detection"]["selection_1"]


def test_bundled_integration_rows_match_official_names():
    rows = load_product_map()["integration"]
    assert {k: v["title"] for k, v in rows.items()} == {
        "aws": "aws", "gcp": "gcp", "github": "github", "office365": "o365", "ms-graph": "azure",
        "docker": "docker"}


# --- output -----------------------------------------------------------------------------------

def test_write_output_removes_stale_yaml(tmp_path):
    (tmp_path / "rule_1.yml").write_text("old")
    (tmp_path / "keep.txt").write_text("mine")
    write_output(list(convert('<rule id="1" level="3"><match>x</match></rule>').values()), tmp_path)
    assert not (tmp_path / "rule_1.yml").exists() and (tmp_path / "keep.txt").exists()
    assert json.loads((tmp_path / "report.json").read_text())[0]["status"] == NOT_CONVERTED


# --- golden files -----------------------------------------------------------------------------

def test_golden_example_rules(tmp_path):
    """samples/example_rules.xml against our fixture ruleset must give exactly tests/golden/.

    To accept a deliberate change: set SIEM_RULES_UPGRADE_UPDATE_GOLDEN=1 and run this test once.
    """
    out = GOLDEN if os.environ.get("SIEM_RULES_UPGRADE_UPDATE_GOLDEN") else tmp_path
    result = CliRunner().invoke(app, [
        "convert", str(ROOT / "samples" / "example_rules.xml"), "--ruleset", str(FIXTURE_RULESET),
        "--out", str(out), "--product", "Example integration"])
    assert result.exit_code == 0, result.output
    produced = sorted(p.name for p in out.iterdir())
    assert produced == sorted(p.name for p in GOLDEN.iterdir())
    for name in produced:
        assert (out / name).read_text(encoding="utf-8") == (GOLDEN / name).read_text(encoding="utf-8"), name
    for name in produced:
        if name.endswith(".yml"):
            yaml.safe_load((out / name).read_text(encoding="utf-8"))  # valid YAML
