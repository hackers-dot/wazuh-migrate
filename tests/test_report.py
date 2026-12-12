"""Tests for recommendations, the work estimate and the HTML report. All rules are written by us."""

import json
import os
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from siem_rules_upgrade.cli import app
from siem_rules_upgrade.convert import Context, convert_rule, load_level_map, load_product_map
from siem_rules_upgrade.fieldmap import load_field_map
from siem_rules_upgrade.flatten import build_index, flatten_all
from siem_rules_upgrade.parser import parse_rules_text
from siem_rules_upgrade.report import (
    UNCLASSIFIED, load_recommendations, reason_core, recommend, render_html, work_estimate,
)

RECS = load_recommendations()
MITRE = {"attack_version": "1.0", "attribution": "© MITRE test", "license": "license text",
         "tactics": {"TA0011": "Command and Control"},
         "techniques": {"T1105": {"name": "Tool Transfer", "tactics": ["TA0011"]}}}

# One rule (or a small chain) for every place in parser.py, flatten.py, patterns.py and
# convert.py that writes a blocking reason or a todo. test_every_recommendation_is_used keeps
# this list honest: a new emission site needs a new rule here and an entry in the YAML.
CORPUS = """
<rule id="1" level="0"><srcip>1.1.1.1</srcip><description>grouping</description></rule>
<rule id="2" level="15"><srcip>1.1.1.1</srcip><description>unmapped level</description></rule>
<rule id="3" level="5" frequency="5" timeframe="60"><if_matched_sid>1</if_matched_sid><same_source_ip />
  <description>freq</description></rule>
<rule id="4" level="5"><match>boom</match><description>free text</description></rule>
<rule id="5" level="5"><field name="win.system.channel">^Security$</field><description>win</description></rule>
<rule id="6" level="5"><field name="aws.x">y</field><description>unmapped</description></rule>
<rule id="7" level="5"><list field="srcip" lookup="address_match_key">etc/lists/x</list>
  <description>cdb</description></rule>
<rule id="8" level="5"><if_fts /><srcip>1.1.1.1</srcip><description>fts</description></rule>
<rule id="9" level="5"><if_group>somegroup</if_group><srcip>1.1.1.1</srcip><description>g</description></rule>
<rule id="10" level="5"><if_sid>99999</if_sid><description>missing parent</description></rule>
<rule id="11" level="5"><if_sid>12</if_sid><description>cycle</description></rule>
<rule id="12" level="5"><if_sid>11</if_sid><description>cycle</description></rule>
<rule id="13" level="5"><field name="win.eventdata.image">(a|b)</field><description>rejected</description></rule>
<rule id="14" level="5"><field name="win.eventdata.image">a\\</field><description>lone backslash</description></rule>
<rule id="15" level="5"><srcip>host.example</srcip><description>bad ip</description></rule>
<rule id="16" level="5"><srcip> 1.1.1.1</srcip><description>edge space</description></rule>
<rule id="17" level="5"><srcip>$NOPE</srcip><description>variable</description></rule>
<rule id="18" level="5"><decoded_as>app</decoded_as><description>only unknown decoder</description></rule>
<rule id="19" level="5"><foo>x</foo><srcip>1.1.1.1</srcip><description>unknown tag</description></rule>
<rule id="20" level="0"><decoded_as>sshd</decoded_as></rule>
<rule id="21" level="0"><decoded_as>app</decoded_as></rule>
<rule id="22" level="5"><if_sid>20, 21</if_sid><srcip>1.1.1.1</srcip><description>mixed</description></rule>
<rule id="23" level="5"><decoded_as>sshd</decoded_as><description>only known decoder</description></rule>
<rule id="24" level="5"><field name="integration">virustotal</field><srcip>1.1.1.1</srcip>
  <description>unknown integration</description></rule>
<rule id="25" level="5"><url>/x</url><description>ambiguous</description></rule>
<rule id="26" level="5"><field name="win.eventdata.image" type="pcre2">abc</field><description>case</description></rule>
<rule id="27" level="5"><srcip negate="yes">1.1.1.1</srcip><description>negate</description></rule>
<rule id="28" level="5"><field name="win.eventdata.image">^x$</field><description>not in csv</description></rule>
<rule id="29" level="5" noalert="1"><srcip>1.1.1.1</srcip><mitre><id>T9999</id></mitre>
  <group>pci_dss_10.2.4,</group></rule>
<rule id="30" level="5"><decoded_as>app</decoded_as><srcip>1.1.1.1</srcip><description>t $(srcip)</description></rule>
<rule id="31" level="5"><srcip>1.1.1.1</srcip><options>strange_option</options><description>opt</description></rule>
"""


def convert_corpus(xml: str = CORPUS) -> list:
    """Convert the corpus with settings that let every todo appear."""
    rules = parse_rules_text(f'<group name="t">{xml}</group>', "corpus.xml").rules
    index, _ = build_index(rules, [])
    levels = load_level_map() | {15: None}
    ctx = Context(load_field_map(), levels, None, {"source.ip"}, load_product_map(), False, MITRE)
    return [convert_rule(f, ctx) for f in flatten_all(rules, index)]


def all_texts(results) -> list[str]:
    """Every blocking reason and todo of the results."""
    return [t for r in results for t in r.reasons + r.todo]


# --- recommendations ----------------------------------------------------------------------------

def test_every_emitted_reason_has_a_recommendation():
    unclassified = [t for t in all_texts(convert_corpus()) if recommend(t, RECS) is UNCLASSIFIED]
    assert unclassified == []


def test_every_recommendation_is_used():
    used = {recommend(t, RECS)["id"] for t in all_texts(convert_corpus())}
    assert {r["id"] for r in RECS} - used == set()


def test_recommendation_kind_matches_where_it_is_used():
    for r in convert_corpus():
        assert all(recommend(t, RECS)["kind"] == "blocking" for t in r.reasons), r.reasons
        assert all(recommend(t, RECS)["kind"] == "todo" for t in r.todo), r.todo


def test_recommendation_docs_are_official_pages():
    assert all(r["doc"] is None or r["doc"].startswith("https://documentation.wazuh.com/") for r in RECS)


@pytest.mark.skipif(not os.environ.get("SIEM_RULES_UPGRADE_RULESET"), reason="set SIEM_RULES_UPGRADE_RULESET")
def test_every_reason_of_a_real_ruleset_is_classified(tmp_path):
    """Optional: convert your whole 4.x ruleset and classify every reason (never copied here)."""
    ruleset = os.environ["SIEM_RULES_UPGRADE_RULESET"]
    result = CliRunner().invoke(app, ["convert", ruleset, "--ruleset", ruleset, "--out", str(tmp_path)])
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    texts = [t for e in report for t in e["reasons"] + e["todo"]]
    assert texts and [t for t in texts if recommend(t, RECS) is UNCLASSIFIED] == [], result.output


def test_reason_core_strips_labels_and_ancestors():
    assert reason_core("[5] <field a.b> 'x': no WCS field") == "no WCS field"
    assert reason_core('[5] <match> "it\'s": free-text <match>') == "free-text <match>"
    assert reason_core("ancestor 7: <list>: CDB list lookup") == "<list>: CDB list lookup"


def test_label_value_cannot_fake_a_category():
    # The value looks like another reason; only the text after the label counts.
    assert recommend("[1] <match> 'CDB list lookup': free-text <match> on the raw log", RECS)["id"] == "free_text"


@pytest.mark.parametrize("text", ["- id: x\n", "- {id: a, kind: bad, match: x, explanation: e, action: a, "
                                  "doc: null, live_check: true, evidence: documented}\n"])
def test_bad_recommendations_file(tmp_path, text):
    path = tmp_path / "r.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="recommendations"):
        load_recommendations(path)


def test_work_estimate_counts_each_rule_once_per_category():
    results = convert_corpus('<rule id="1" level="5"><match>a</match><regex>b</regex></rule>'
                             '<rule id="2" level="5"><match>c</match></rule>')
    assert [(rec["id"], ids) for rec, ids in work_estimate(results, RECS)] == [("free_text", [1, 2])]


# --- HTML ---------------------------------------------------------------------------------------

EVIL = """<rule id="40" level="5"><srcip>1.1.1.1</srcip>
  <description><![CDATA[<script>alert("x")</script> & 'q']]></description>
  <mitre><id>T1105</id></mitre></rule>"""


def test_html_escapes_rule_content():
    html = render_html(convert_corpus(EVIL), RECS, MITRE)
    assert '<script>alert("x")' not in html and "</script> &" not in html
    assert html.count("<script>") == 1  # only our own filter script
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#x27;q&#x27;" in html
    assert "&lt;![CDATA[&lt;script&gt;alert(&quot;x&quot;)" in html  # the original XML, escaped


def test_html_has_no_external_resources_and_only_doc_links():
    html = render_html(convert_corpus(), RECS, MITRE)
    for bad in ("src=", "<link", "@import", "url("):
        assert bad not in html
    allowed = ("https://documentation.wazuh.com/", "https://github.com/wazuh/")
    urls = re.findall(r"https?://[^\s\"'<>)]+", html)
    assert urls and [u for u in urls if not u.startswith(allowed)] == []
    hrefs = re.findall(r'href="([^"]*)"', html)
    assert all(h.startswith(("#rule-", "https://documentation.wazuh.com/")) for h in hrefs)


def test_html_contents():
    html = render_html(convert_corpus(EVIL + CORPUS), RECS, MITRE)
    assert "Nothing was sent anywhere" in html
    assert "not affiliated with or endorsed by Wazuh, Inc." in html
    assert 'id="rule-40"' in html and 'id="rule-29"' in html
    assert "Work estimate" in html and 'id=q type=search' in html
    assert "[22] srcip = 1.1.1.1" in html  # flattened conditions show the rule they came from
    assert "© MITRE test" in html and "license text" in html


def test_cli_html(tmp_path):
    xml = tmp_path / "rules.xml"
    xml.write_text(f'<group name="t">{EVIL}</group>', encoding="utf-8")
    ruleset = tmp_path / "ruleset"
    ruleset.mkdir()
    result = CliRunner().invoke(app, ["convert", str(xml), "--ruleset", str(ruleset), "--out",
                                      str(tmp_path / "out"), "--html"])
    assert result.exit_code == 0, result.output
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "Rule 40" in html and "MITRE ATT&amp;CK®" in html
