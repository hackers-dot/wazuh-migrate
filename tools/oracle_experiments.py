"""DEV-ONLY: the experiments for docs/wazuh5-format-notes.md section 8.4, run with logtest_oracle.

Usage:  python tools/oracle_experiments.py controls|all   (needs the lab VM)
Writes tests/fixtures/oracle_wazuh_4.14.11.json so tests never need the VM.
All patterns here are written by us; nothing comes from the Wazuh ruleset.
"""

import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from logtest_oracle import Experiment as E, run_experiments  # noqa: E402

FIXTURE = Path(__file__).parent.parent / "tests" / "fixtures" / "oracle_wazuh_4.14.11.json"
CASES = ["Failed", "failed", "FAILED", "xfAiLeDx"]

EXPERIMENTS = [
    # --- controls: documented behaviour, proves the oracle itself works ---
    E("control exact line, match", "match", "osmatch", "^wmprobe$", ["wmprobe", "xwmprobe", "wmprobex"]),
    E("control exact value, field", "field", "osmatch", "^wmprobe$", ["wmprobe", "xwmprobe", "wmprobex"]),
    E("control action is filled", "action", "pcre2", "^Fail$", ["Fail", "Failx", "xFail"]),
    E("control tab survives", "match", "pcre2", r"^1\t2$", ["1\t2", "1 2", "12"]),
    E("control . is literal", "regex", "osregex", "1.2", ["1.2", "1x2", "12"]),
    E("control \\. is any char", "regex", "osregex", r"^1\.2$", ["1x2", "1.2", "12"]),
    E("control \\w has - @ _", "regex", "osregex", r"^\w+$", ["a-b@c_d", "a.b", "a b"]),
    E("control \\s is space only", "regex", "osregex", r"^1\s2$", ["1 2", "1\t2", "12"]),
    E("control \\p set", "field", "osregex", r"^\p$", ["(", "|", "/", "@", "_", "\\", "^", "~"]),
    E("control unanchored osregex", "regex", "osregex", "12", ["x12y", "1 2", "21"]),
    E("control unanchored osmatch", "match", "osmatch", "12", ["x12y", "1 2", "21"]),
    # --- 1. case sensitivity ---
    E("1 case osmatch match", "match", "osmatch", "Failed", CASES),
    E("1 case osregex regex", "regex", "osregex", "Failed", CASES),
    E("1 case osregex field", "field", "osregex", "Failed", CASES),
    E("1 case osmatch field", "field", "osmatch", "Failed", CASES),
    # --- 2. + or * after something that is not a backslash class ---
    E("2 0+", "regex", "osregex", "0+", ["0", "00", "0+", "+", "1"]),
    E("2 \\(*", "regex", "osregex", r"\(*", ["(", "((", "(*", "*", "x"]),
    E("2 (1)+", "regex", "osregex", "(1)+", ["1", "11", "1+", "(1)+"]),
    # --- 3. ^ not at start / $ not at end of an alternative ---
    E("3 1^2 osregex", "regex", "osregex", "1^2", ["1^2", "12", "1 2", "^"]),
    E("3 1^2 osmatch", "match", "osmatch", "1^2", ["1^2", "12", "1 2", "^"]),
    E("3 1$2 osregex", "regex", "osregex", "1$2", ["1$2", "12", "1", "2"]),
    E("3 1$2 osmatch", "match", "osmatch", "1$2", ["1$2", "12", "1", "2"]),
    # --- 4. backtracking ---
    E("4 \\w+@x", "regex", "osregex", r"\w+@x", ["user@x", "u@x", "@x", "a@@x"]),
    E("4 \\d+\\d", "regex", "osregex", r"\d+\d", ["12", "123", "1"]),
    E("4 \\w+\\w", "regex", "osregex", r"\w+\w", ["ab", "a", "abc"]),
    E("4 '\\S+'", "regex", "osregex", r"'\S+'", ["'abc'", "'a'", "'a b'"]),
    E("4 \\.+ x$", "regex", "osregex", r"\.+ x$", ["1 2 x", "1 x", " x"]),
    E("4 \\.* x", "regex", "osregex", r"\.* x", [" x", "1 x", "x"]),
    E("4 doc example", "regex", "osregex", r"\p*\d*\s*\w*:", [":", "a:", "1 a:", "::"]),
    E("4 \\d+\\.\\d+", "regex", "osregex", r"\d+\.\d+", ["1.2", "12", "1x2", "123", "1"]),
    E("4 \\d+\\s*\\d", "regex", "osregex", r"\d+\s*\d", ["12", "1 2", "1"]),
    # --- 5. alternation inside a group, nested groups ---
    E("5 (1|2)", "regex", "osregex", "(1|2)", ["1", "2", "(1|2)", "1|2", "3"]),
    E("5 ((1))", "regex", "osregex", "((1))", ["1", "((1))", "2"]),
    # --- 6. backslash escapes not in the tables; backslash in osmatch ---
    E("6 \\-1", "regex", "osregex", r"\-1", ["-1", "1", "\\-1"]),
    E("6 \\x3C", "regex", "osregex", r"\x3C", ["<", "x3C", "\\x3C"]),
    E("6 \\/", "regex", "osregex", r"\/", ["/", "\\/", "x"]),
    E("6 osmatch 1\\|2", "match", "osmatch", r"1\|2", ["1|2", "1\\|2", "1", "2"]),
    E("6 osmatch \\S+", "match", "osmatch", r"\S+", ["\\S+", "abc", "S+"]),
    # --- 7. ! in osmatch ---
    E("7 !12", "match", "osmatch", "!12", ["12", "34", "!12"]),
    E("7 1!2", "match", "osmatch", "1!2", ["1!2", "12", "1"]),
    E("7 12|!34", "match", "osmatch", "12|!34", ["12", "34", "56", "!34"]),
    # --- 8. empty pattern / empty alternative ---
    E("8 empty osmatch", "match", "osmatch", "", ["x", "1", "-"]),
    E("8 empty osregex", "regex", "osregex", "", ["x", "1", "-"]),
    E("8 1||2 osmatch", "match", "osmatch", "1||2", ["1", "2", "3", "||"]),
    E("8 1| osmatch", "match", "osmatch", "1|", ["1", "2", "x"]),
    E("8 1||2 osregex", "regex", "osregex", "1||2", ["1", "2", "3", "||"]),
    # --- 9. spaces next to | (and at the edges of the whole value) ---
    E("9 1| 2 osmatch", "match", "osmatch", "1| 2", ["x 2", "x2", "2", "1"]),
    E("9 1 |2 osmatch", "match", "osmatch", "1 |2", ["1 x", "1x", "1", "2"]),
    E("9 1| 2 osregex", "regex", "osregex", "1| 2", ["x 2", "x2", "2"]),
    E("9 leading space", "match", "osmatch", " 2", ["x 2", "x2", "2"]),
    E("9 trailing space", "match", "osmatch", "1 ", ["1 x", "1x", "1"]),
    # --- 10. <action> type default ---
    E("10 action ^Fail", "action", None, "^Fail", ["Fail", "Failed", "^Fail", "xFail"]),
    E("10 action Fail", "action", None, "Fail", ["Fail", "xFailx", "fail"]),
    E("10 action \\d+", "action", None, r"\d+", ["123", "\\d+", "x"]),
    # --- 11. negate="yes" on a field the event does not have ---
    E("11 negate, field absent", "field", "osregex", "^1$", ["1", "2"], negate=True,
      field_name="wm_absent", event_field="wm_other"),
    E("11 negate, field present", "field", "osregex", "^1$", ["1", "2"], negate=True,
      field_name="wm_absent", event_field="wm_absent"),
    E("11 control, no negate, absent", "field", "osregex", "^1$", ["1", "2"],
      field_name="wm_absent", event_field="wm_other"),
    # --- derived reading: ? [ ] { } ! are plain characters in OS_Regex ---
    E("derived ?[1]{2}!", "regex", "osregex", "?[1]{2}!", ["?[1]{2}!", "x?[1]{2}!y", "11", "?11!"]),
    E("derived 1?2", "regex", "osregex", "1?2", ["1?2", "12", "2"]),
    E("derived [12]", "regex", "osregex", "^[12]$", ["[12]", "1", "2"]),
    E("derived 1{2}", "regex", "osregex", "^1{2}$", ["1{2}", "11"]),
]


CONTROLS = [e for e in EXPERIMENTS if e.name.startswith("control")]


def main(which: str) -> None:
    """Run the controls only ('controls') or everything ('all'); print; save the fixture for 'all'."""
    chosen = CONTROLS if which == "controls" else EXPERIMENTS
    run_experiments(chosen)
    for exp in chosen:
        print(f"{exp.name:34} {exp.pattern_type or 'default'} {exp.pattern!r}")
        for text, result in exp.results.items():
            print(f"    {text!r:16} {result}")
        for err in exp.load_errors[:1]:
            print(f"    LOAD ERROR: {err[:200]}")
    if which != "all":
        return
    FIXTURE.parent.mkdir(exist_ok=True)
    FIXTURE.write_text(json.dumps([asdict(e) for e in EXPERIMENTS], indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "controls")
