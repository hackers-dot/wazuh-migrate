"""Tests for the field map loader and the fields.csv check."""

import pytest

from siem_rules_upgrade.fieldmap import load_field_map, load_wcs_fields, missing_wcs_fields

CSV_HEADER = "ECS_Version,Indexed,Field_Set,Field,Type,Level,Normalization,Example,Description\n"


def write(tmp_path, name, text):
    """Write a small file and return its path."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_bundled_map_loads_and_is_consistent():
    mappings = load_field_map()
    assert mappings["srcip"].wcs_field == "source.ip"
    assert mappings["srcip"].confidence == "candidate"
    assert mappings["srcuser"].wcs_field == "user.name"  # official migration table
    assert mappings["dstuser"].alternatives == ["destination.user.name", "user.target.name"]
    assert mappings["hostname"].wcs_field == "observer.hostname"  # official, not host.hostname
    assert mappings["win.eventdata.hashes"].confidence == "none"  # split per algorithm in 5.x
    assert mappings["extra_data"].confidence == "none"
    assert mappings["extra_data"].wcs_names() == []
    assert all(m.source.startswith("https://") for m in mappings.values())


def test_bundled_map_covers_research_sections_4_and_9():
    expected = {
        "srcip", "dstip", "srcport", "dstport", "srcuser", "dstuser", "user", "url",
        "program_name", "hostname", "protocol", "action", "status", "id", "extra_data",
        "location", "full_log", "win.system.eventID", "win.eventdata.image",
        "win.eventdata.commandLine", "win.eventdata.parentImage", "win.eventdata.targetUserName",
        # section 9 (official migration table and examples)
        "integration", "win.system.computer", "win.system.providerName", "win.system.channel",
        "win.system.severityValue", "win.eventdata.processName", "win.eventdata.detectionUser",
        "win.eventdata.imageLoaded", "win.eventdata.signed", "win.eventdata.signature",
        "win.eventdata.signatureStatus", "win.eventdata.hashes",
    }
    assert set(load_field_map()) == expected


@pytest.mark.parametrize("entry, problem", [
    ("{wcs_field: a.b, confidence: maybe, reason: r, source: https://x}", "confidence must be"),
    ("{wcs_field: null, confidence: candidate, reason: r, source: https://x}", "candidate needs"),
    ("{wcs_field: null, alternatives: [a], confidence: ambiguous, reason: r, source: https://x}",
     "ambiguous needs"),
    ("{wcs_field: a.b, confidence: none, reason: r, source: https://x}", "none needs"),
    ("{wcs_field: a.b, confidence: candidate, reason: r, source: http://x}", "https"),
    ("{confidence: none, reason: r, source: https://x}", "missing or bad key"),
])
def test_bad_entries_are_rejected(tmp_path, entry, problem):
    path = write(tmp_path, "map.yaml", f"srcip: {entry}\n")
    with pytest.raises(ValueError, match=problem):
        load_field_map(path)


def test_load_wcs_fields(tmp_path):
    path = write(tmp_path, "fields.csv", CSV_HEADER + '9.1.0,true,source,source.ip,ip,core,,,"IP, of source"\n')
    assert load_wcs_fields(path) == {"source.ip"}


def test_load_wcs_fields_rejects_other_csv(tmp_path):
    with pytest.raises(ValueError, match="no 'Field' column"):
        load_wcs_fields(write(tmp_path, "x.csv", "a,b\n1,2\n"))


def test_missing_wcs_fields(tmp_path):
    path = write(tmp_path, "map.yaml", """
srcip: {wcs_field: source.ip, confidence: candidate, reason: r, source: https://x}
url: {wcs_field: null, alternatives: [url.original, url.full], confidence: ambiguous, reason: r, source: https://x}
extra_data: {wcs_field: null, confidence: none, reason: r, source: https://x}
""")
    mappings = load_field_map(path)
    assert missing_wcs_fields(mappings, {"source.ip", "url.full"}) == ["url -> url.original"]
    assert missing_wcs_fields(mappings, {"source.ip", "url.full", "url.original"}) == []
