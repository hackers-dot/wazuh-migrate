"""Tests for the siem-rules-upgrade CLI."""

from typer.testing import CliRunner

from siem_rules_upgrade.cli import app

runner = CliRunner()


def test_help_works():
    """--help exits cleanly and mentions the convert command."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "convert" in result.output


def test_missing_input_file_gives_clear_error():
    """A non-existent input file fails with a 'does not exist' message."""
    result = runner.invoke(app, ["convert", "no_such_file.xml"])
    assert result.exit_code != 0
    assert "does not exist" in result.output


def _write(folder, name, text):
    """Write a small rules file into a temp folder."""
    (folder / name).write_text(text)


def test_inspect_exit_code_zero_without_errors(tmp_path):
    _write(tmp_path, "ok.xml", '<group name="g"><rule id="1" level="1"/></group>')
    result = runner.invoke(app, ["inspect", str(tmp_path / "ok.xml")])
    assert result.exit_code == 0
    assert "1 rule(s) parsed from 1 file(s)" in result.output


def test_inspect_prints_errors_and_exits_one(tmp_path):
    _write(tmp_path, "bad.xml", '<group name="g"><rule level="1"/><rule id="2" level="1"/></group>')
    result = runner.invoke(app, ["inspect", str(tmp_path)])
    assert result.exit_code == 1
    assert "2  level=1" in result.output
    assert "ERROR" in result.output and "missing its id" in result.output


def test_inspect_summary(tmp_path):
    _write(tmp_path, "a.xml", '<group name="g"><rule id="1" level="1" frequency="2"/>'
                              '<rule id="2" level="1"><list>x</list><list>y</list></rule></group>')
    _write(tmp_path, "b.xml", '<group name="g"><rule id="3" level="1"/>'
                              '<rule id="4" level="1"><options>no_full_log</options></rule>'
                              '<rule id="5" level="1"><match>a < b</match></rule></group>')
    result = runner.invoke(app, ["inspect", str(tmp_path), "--summary"])
    assert result.exit_code == 0  # warnings alone do not fail
    out = result.output
    assert "files: 2" in out and "rules parsed: 5" in out
    assert "parse errors: 0" in out and "parse warnings: 1" in out
    assert "rules with no unsupported items: 2" in out
    assert "rules with only notes: 1" in out
    assert "rules with at least one blocking item: 2" in out
    blocking, notes = out.split("top blocking reasons:")[1].split("top notes:")
    assert "     1  <list>: CDB list lookup not supported yet" in blocking
    assert "<options> no_full_log" in notes and "<options>" not in blocking
    assert "WARNING" in out and "lenient mode" in out
    assert "level=" not in out


def test_check_fields_ok_and_missing(tmp_path):
    from siem_rules_upgrade.fieldmap import load_field_map
    names = {n for m in load_field_map().values() for n in m.wcs_names()}
    header = "ECS_Version,Indexed,Field_Set,Field,Type,Level,Normalization,Example,Description\n"
    full = tmp_path / "full.csv"
    full.write_text(header + "".join(f"9.1.0,true,x,{n},keyword,core,,,d\n" for n in sorted(names)))
    result = runner.invoke(app, ["check-fields", "--wcs-fields", str(full)])
    assert result.exit_code == 0, result.output
    assert "0 missing" in result.output

    partial = tmp_path / "partial.csv"
    partial.write_text(header + "9.1.0,true,source,source.ip,ip,core,,,d\n")
    result = runner.invoke(app, ["check-fields", "--wcs-fields", str(partial)])
    assert result.exit_code == 1
    assert "MISSING dstip -> destination.ip" in result.output


def test_inspect_scope(tmp_path):
    _write(tmp_path, "a.xml", '<group name="g"><rule id="1" level="1"><match>x</match></rule>'
                              '<rule id="2" level="1"><if_sid>1</if_sid></rule></group>')
    result = runner.invoke(app, ["inspect", str(tmp_path), "--scope"])
    assert result.exit_code == 0
    assert "max if_sid chain depth: 1" in result.output
    assert "level=" not in result.output


def test_flatten_command(tmp_path):
    ruleset = tmp_path / "ruleset"
    ruleset.mkdir()
    _write(ruleset, "base.xml", '<group name="g"><rule id="1" level="0"><decoded_as>app</decoded_as></rule>'
                                '<rule id="2" level="3"><if_sid>1</if_sid><match>bad</match></rule></group>')
    local = tmp_path / "local.xml"
    _write(tmp_path, "local.xml", '<group name="l"><rule id="100" level="5"><if_sid>2</if_sid>'
                                          '<srcip>1.1.1.1</srcip></rule>'
                                          '<rule id="101" level="5"><if_sid>77</if_sid></rule></group>')
    result = runner.invoke(app, ["flatten", str(local), "--ruleset", str(ruleset), "--rule-id", "100"])
    assert result.exit_code == 0, result.output
    assert result.output.splitlines() == [
        "rule 100  path 1 (1 > 2 > 100):",
        "  [1] decoded_as = app",
        "  [2] match = bad   (osmatch)",
        "  [100] srcip = 1.1.1.1",
    ]
    result = runner.invoke(app, ["flatten", str(local), "--ruleset", str(ruleset)])
    assert result.exit_code == 1  # rule 101 has a missing parent
    assert "ERROR rule 101: parent 77 not found" in result.output
    result = runner.invoke(app, ["flatten", str(local), "--ruleset", str(ruleset), "--rule-id", "5"])
    assert result.exit_code == 1 and "rule 5 not found" in result.output
    result = runner.invoke(app, ["flatten", str(ruleset), "--ruleset", str(ruleset), "--summary"])
    assert result.exit_code == 0 and "rules flattened: 2" in result.output


def test_inspect_patterns(tmp_path):
    _write(tmp_path, "a.xml", '<group name="g"><rule id="1" level="1"><match>^1</match>'
                              '<regex>\\d+</regex></rule></group>')
    result = runner.invoke(app, ["inspect", str(tmp_path), "--patterns"])
    assert result.exit_code == 0
    assert "patterns: 2" in result.output and "modifier: 1" in result.output
