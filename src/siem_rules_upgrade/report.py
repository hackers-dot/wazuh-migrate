"""Recommendations for every reason and todo, the work estimate, and the offline HTML report.

The HTML is one self-contained file: inline CSS and JavaScript, no external scripts, styles,
fonts or images. Every piece of rule content goes through html.escape. The only links point to
the official documentation pages in data/recommendations.yaml.
"""

import re
from collections import defaultdict
from html import escape
from importlib.resources import files
from pathlib import Path

import yaml

from siem_rules_upgrade import __version__
from siem_rules_upgrade.convert import CONVERTED, NEEDS_REVIEW, NOT_CONVERTED, Result, to_yaml
from siem_rules_upgrade.flatten import format_flattened

KINDS = {"blocking", "todo"}
EVIDENCE = {"documented", "needs verification"}
REC_KEYS = {"id", "kind", "match", "explanation", "action", "doc", "live_check", "evidence"}
# "[123] <field x> 'value': " (convert.py labels; repr() may use either quote) and "ancestor 5: ".
LABEL = re.compile(r"""^\[\d+\] <[^>]*>(?: (?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"))?: """)
ANCESTOR = re.compile(r"^ancestor \d+: ")
UNCLASSIFIED = {"id": "unclassified", "kind": "?", "explanation": "No recommendation yet.",
                "action": "Read the reason and convert this part by hand.", "doc": None,
                "live_check": True, "evidence": "needs verification"}


def load_recommendations(path: str | Path | None = None) -> list[dict]:
    """Load data/recommendations.yaml (or path), check every entry, compile its regex."""
    text = Path(path).read_text(encoding="utf-8") if path else (
        files("siem_rules_upgrade") / "data" / "recommendations.yaml").read_text(encoding="utf-8")
    recs = yaml.safe_load(text) or []
    for rec in recs:
        problem = _rec_problem(rec)
        if problem:
            raise ValueError(f"recommendations: entry {rec.get('id') if isinstance(rec, dict) else rec!r}: {problem}")
        rec["regex"] = re.compile(rec["match"])
    if len({r["id"] for r in recs}) != len(recs):
        raise ValueError("recommendations: ids must be unique")
    return recs


def _rec_problem(rec) -> str | None:
    """Why one recommendations entry is bad, or None."""
    if not isinstance(rec, dict) or set(rec) != REC_KEYS:
        return f"needs exactly the keys {sorted(REC_KEYS)}"
    if rec["kind"] not in KINDS or rec["evidence"] not in EVIDENCE:
        return f"kind must be one of {sorted(KINDS)}, evidence one of {sorted(EVIDENCE)}"
    if rec["doc"] is not None and not str(rec["doc"]).startswith("https://"):
        return "doc must be an https URL or null"
    if not isinstance(rec["live_check"], bool):
        return "live_check must be true or false"
    try:
        re.compile(rec["match"])
    except re.error as err:
        return f"bad regex: {err}"
    return None


def reason_core(text: str) -> str:
    """The reason without its '[id] <tag> 'value': ' label and 'ancestor N: ' prefixes."""
    while True:
        stripped = LABEL.sub("", ANCESTOR.sub("", text), count=1)
        if stripped == text:
            return text
        text = stripped


def recommend(text: str, recs: list[dict]) -> dict:
    """The first recommendation whose regex matches the reason, or UNCLASSIFIED."""
    core = reason_core(text)
    return next((r for r in recs if r["regex"].search(core)), UNCLASSIFIED)


def rule_recommendations(r: Result, recs: list[dict]) -> list[dict]:
    """The distinct recommendations for one rule's reasons and todos, blocking ones first."""
    found = [recommend(t, recs) for t in r.reasons + r.todo]
    return list({rec["id"]: rec for rec in found}.values())


def work_estimate(results: list[Result], recs: list[dict]) -> list[tuple[dict, list[int]]]:
    """(recommendation, rule ids) per category, most rules first.

    Blocking reasons are counted for not_converted rules, todos for needs_review rules; each rule
    counts once per category.
    """
    groups: dict[str, list[int]] = defaultdict(list)
    by_id = {r["id"]: r for r in recs} | {"unclassified": UNCLASSIFIED}
    for r in results:
        texts = r.reasons if r.status == NOT_CONVERTED else r.todo
        for rec_id in dict.fromkeys(recommend(t, recs)["id"] for t in texts):
            groups[rec_id].append(r.rule.id)
    return sorted(((by_id[k], ids) for k, ids in groups.items()), key=lambda x: (-len(x[1]), x[0]["id"]))


# --- HTML ---------------------------------------------------------------------------------------

CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#5b6470;--line:#d9dde3;--card:#f6f8fa;--ok:#1a7f37;--warn:#9a6700;--bad:#cf222e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--card:#161b22;--ok:#3fb950;--warn:#d29922;--bad:#f85149}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:16px}
h1{font-size:1.6em;margin:.2em 0}h2{font-size:1.15em;margin:0}
.local{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px 12px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid var(--line);padding:6px;text-align:left;vertical-align:top}
th{background:var(--card)}.num{text-align:right}
pre{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:8px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:13px}
section.rule{border:1px solid var(--line);border-radius:8px;padding:12px;margin:12px 0}
.badge{border-radius:10px;padding:1px 8px;font-size:.85em;font-weight:600;color:#fff}
.converted{background:var(--ok)}.needs_review{background:var(--warn)}.not_converted{background:var(--bad)}
.muted{color:var(--muted)}a{color:inherit}
input{font:inherit;padding:6px 10px;width:100%;max-width:420px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
"""

SCRIPT = """
var box=document.getElementById('q'),rules=document.querySelectorAll('section.rule'),count=document.getElementById('count');
box.addEventListener('input',function(){var q=box.value.trim().toLowerCase(),n=0;
rules.forEach(function(s){var show=!q||s.textContent.toLowerCase().indexOf(q)>=0;s.hidden=!show;if(show)n++;});
count.textContent=n+' of '+rules.length+' rules shown';});
"""


def _doc_link(rec: dict) -> str:
    """An escaped link to the recommendation's official page, or ''."""
    return f'<a href="{escape(rec["doc"])}">docs</a>' if rec["doc"] else ""


def _flags(rec: dict) -> str:
    """'live Wazuh 5 check' / 'needs verification' labels for a recommendation."""
    flags = (["live Wazuh 5 check needed"] if rec["live_check"] else []) + \
        (["needs verification"] if rec["evidence"] != "documented" else [])
    return escape(", ".join(flags) or "documented")


def _list(title: str, items: list[str]) -> str:
    """A titled bullet list of escaped items, or '' if empty."""
    if not items:
        return ""
    return f"<h3>{escape(title)}</h3><ul>" + "".join(f"<li>{escape(i)}</li>" for i in items) + "</ul>"


def summary_html(results: list[Result], recs: list[dict]) -> str:
    """Totals and the work estimate table."""
    counts = {s: sum(1 for r in results if r.status == s) for s in (CONVERTED, NEEDS_REVIEW, NOT_CONVERTED)}
    rows = []
    for rec, ids in work_estimate(results, recs):
        links = ", ".join(f'<a href="#rule-{i}">{i}</a>' for i in ids[:30]) + (" …" if len(ids) > 30 else "")
        rows.append(f"<tr><td>{escape(rec['id'])}</td><td>{escape(rec['kind'])}</td>"
                    f"<td class=num>{len(ids)}</td><td>{escape(rec['explanation'])}<br>"
                    f"<b>Do:</b> {escape(rec['action'])} {_doc_link(rec)}</td>"
                    f"<td>{_flags(rec)}</td><td>{links}</td></tr>")
    totals = "".join(f"<tr><td><span class='badge {s}'>{s}</span></td><td class=num>{n}</td></tr>"
                     for s, n in counts.items())
    return (f"<h2>Summary</h2><table><tr><th>Status</th><th>Rules</th></tr>{totals}"
            f"<tr><td>total</td><td class=num>{len(results)}</td></tr></table>"
            "<h2>Work estimate</h2><p class=muted>Rules grouped by what blocks them (not_converted) "
            "or what a human must check (needs_review). A rule can appear in several rows.</p>"
            "<table><tr><th>Category</th><th>Kind</th><th>Rules</th><th>What it means / what to do</th>"
            "<th>Check</th><th>Rule ids</th></tr>" + "".join(rows) + "</table>")


def rule_html(r: Result, recs: list[dict]) -> str:
    """One rule's section."""
    rule = r.rule
    flat = "\n".join(format_flattened(r.flat)) if r.flat else "(not available)"
    yaml_text = to_yaml(r.sigma) if r.sigma else "No YAML written: see the blocking reasons."
    rec_items = "".join(f"<li><b>{escape(rec['id'])}</b>: {escape(rec['action'])} {_doc_link(rec)} "
                        f"<span class=muted>({_flags(rec)})</span></li>"
                        for rec in rule_recommendations(r, recs))
    return (f'<section class="rule" id="rule-{rule.id}"><h2>Rule {rule.id} '
            f'<span class="badge {r.status}">{r.status}</span></h2>'
            f"<p>{escape(rule.description.strip() or '(no description)')} "
            f"<span class=muted>{escape(Path(rule.source_file).name)}, level {rule.level}</span></p>"
            + _list("Blocking reasons", r.reasons) + _list("Todo", r.todo)
            + (f"<h3>Recommendations</h3><ul>{rec_items}</ul>" if rec_items else "")
            + f"<details><summary>Original 4.x XML</summary><pre>{escape(rule.raw_xml)}</pre></details>"
            f"<details><summary>Flattened conditions ([rule id] each came from)</summary><pre>{escape(flat)}</pre></details>"
            f"<details{' open' if r.sigma else ''}><summary>Wazuh 5 YAML</summary><pre>{escape(yaml_text)}</pre></details>"
            + (f"<details><summary>Notes ({len(r.notes)})</summary>{_list('Notes', r.notes)}</details>" if r.notes else "")
            + "</section>")


def render_html(results: list[Result], recs: list[dict], mitre: dict | None = None) -> str:
    """The whole report as one self-contained HTML string."""
    footer = (f"<p>Made with siem-rules-upgrade {escape(__version__)}, an unofficial tool for Wazuh. "
              "Not affiliated with or endorsed by Wazuh, Inc.</p>")
    if mitre and any(r.rule.mitre_ids for r in results):
        footer += (f"<p>MITRE ATT&amp;CK® {escape(mitre['attack_version'])} names and tactics. "
                   f"{escape(mitre['attribution'])}</p><p>{escape(mitre['license'])}</p>")
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>Wazuh 5 readiness report - siem-rules-upgrade</title><style>{CSS}</style></head><body>"
            "<h1>Wazuh 5 readiness report</h1>"
            f"<p class=local>Generated locally by siem-rules-upgrade {escape(__version__)}. Nothing was sent "
            "anywhere: this file loads no external scripts, styles or fonts. siem-rules-upgrade is a community "
            "project, not affiliated with or endorsed by Wazuh, Inc.</p>"
            + summary_html(results, recs)
            + "<h2>Rules</h2><p><input id=q type=search placeholder='Filter by rule id or any text' "
            f"aria-label='Filter rules'> <span id=count class=muted>{len(results)} of {len(results)} "
            "rules shown</span></p>"
            + "".join(rule_html(r, recs) for r in results)
            + f"<footer class=muted>{footer}</footer><script>{SCRIPT}</script></body></html>\n")


def write_html(results: list[Result], out: Path, recs: list[dict], mitre: dict | None = None) -> Path:
    """Write out/report.html and return its path."""
    out.mkdir(parents=True, exist_ok=True)
    path = out / "report.html"
    path.write_text(render_html(results, recs, mitre), encoding="utf-8", newline="\n")
    return path
