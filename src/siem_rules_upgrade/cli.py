"""Command-line interface for siem-rules-upgrade."""

from collections import Counter
from pathlib import Path
from typing import Optional

import typer

from siem_rules_upgrade.convert import (
    CONVERTED, NEEDS_REVIEW, NOT_CONVERTED, Context, convert_rule, load_level_map, load_mitre,
    load_product_map, write_output,
)
from siem_rules_upgrade.report import load_recommendations, write_html
from siem_rules_upgrade.models import BLOCKING, NOTE, ParseIssue, ParseResult, Rule
from siem_rules_upgrade.fieldmap import load_field_map, load_wcs_fields, missing_wcs_fields
from siem_rules_upgrade.flatten import build_index, flatten_all, flatten_summary, format_flattened
from siem_rules_upgrade.parser import parse_path
from siem_rules_upgrade.patterns import pattern_report
from siem_rules_upgrade.scope import DEFAULT_REGEX_TYPE, scope_lines

DISCLAIMER = "Community project, not affiliated with or endorsed by Wazuh, Inc."
app = typer.Typer(help="siem-rules-upgrade: upgrade Wazuh 4.x custom rules to Wazuh 5 YAML (unofficial "
                       "tool for Wazuh). Explains what will break and writes YAML only where it is "
                       "provably safe. " + DISCLAIMER)


RULESET_HELP = "Wazuh 4.x rules folder with the parent rules, e.g. a copy of /var/ossec/ruleset/rules."


@app.command()
def convert(
    input_file: Path = typer.Argument(
        ..., exists=True, readable=True, help="Wazuh 4.x custom rules file (or folder) to convert."
    ),
    ruleset: Path = typer.Option(
        ..., "--ruleset", exists=True, file_okay=False, readable=True, help=RULESET_HELP),
    out: Path = typer.Option(Path("out"), "--out", file_okay=False, help="Folder for the YAML files and report.json."),
    wcs_fields: Optional[Path] = typer.Option(
        None, "--wcs-fields", exists=True, dir_okay=False, readable=True,
        help="Your copy of WCS fields.csv; every output field is checked against it."),
    level_map: Optional[Path] = typer.Option(
        None, "--level-map", exists=True, dir_okay=False, readable=True,
        help="YAML file mapping 4.x levels 0-16 to Wazuh 5 levels (default: data/level_map.yaml)."),
    product: Optional[str] = typer.Option(
        None, "--product", help="metadata.title of your Wazuh 5 integration (logsource.product)."),
    auto_product: bool = typer.Option(
        False, "--auto-product",
        help="Without --product: set logsource.product when every path's decoded_as maps to one "
             "integration title in data/product_map.yaml."),
    html: bool = typer.Option(
        False, "--html", help="Also write OUT/report.html: an offline readiness report with advice per rule."),
) -> None:
    """Convert the rules in INPUT_FILE to Wazuh 5 YAML. The ruleset is only used for parents."""
    custom, index = _load_with_ruleset(input_file, ruleset)
    try:
        ctx = Context(load_field_map(), load_level_map(level_map), product,
                      load_wcs_fields(wcs_fields) if wcs_fields else None,
                      load_product_map(), auto_product, load_mitre())
        recs = load_recommendations() if html else []
    except ValueError as err:
        typer.echo(f"Error: {err}", err=True)
        raise typer.Exit(1)
    results = [convert_rule(f, ctx) for f in flatten_all(custom.rules, index)]
    write_output(results, out)
    if html:
        write_html(results, out, recs, ctx.mitre)
    for r in results:
        typer.echo(f"{r.rule.id}  {r.status}")
    counts = Counter(r.status for r in results)
    typer.echo(", ".join(f"{counts[s]} {s}" for s in (CONVERTED, NEEDS_REVIEW, NOT_CONVERTED))
               + f"; report: {out / ('report.json and report.html' if html else 'report.json')}")
    if custom.errors:
        raise typer.Exit(1)


@app.command()
def inspect(
    path: Path = typer.Argument(
        ..., exists=True, readable=True, help="Wazuh 4.x XML rules file, or a folder of them."
    ),
    summary: bool = typer.Option(False, "--summary", help="Print only totals."),
    scope: bool = typer.Option(False, "--scope", help="Print what the rules' own conditions use."),
    patterns: bool = typer.Option(False, "--patterns", help="Translate every pattern; print totals."),
) -> None:
    """Parse rules and print one line per rule (or totals with --summary). Exits 1 on errors."""
    result = parse_path(path)
    if patterns:
        lines = pattern_report([(c.kind, c.attributes, c.value) for r in result.rules
                                for c in r.conditions if c.kind in DEFAULT_REGEX_TYPE])
    elif scope:
        lines = scope_lines(result.rules)
    elif summary:
        lines = summary_lines(result)
    else:
        lines = [summary_line(r) for r in result.rules]
        lines.append(f"{len(result.rules)} rule(s) parsed from {len(result.files)} file(s)")
    for line in lines:
        typer.echo(line)
    for warning in result.warnings:
        typer.echo(issue_line("WARNING", warning), err=True)
    for error in result.errors:
        typer.echo(issue_line("ERROR", error), err=True)
    if result.errors:
        raise typer.Exit(1)


@app.command()
def flatten(
    path: Path = typer.Argument(
        ..., exists=True, readable=True, help="Custom rules file (or folder) to flatten."
    ),
    ruleset: Path = typer.Option(
        ..., "--ruleset", exists=True, file_okay=False, readable=True, help=RULESET_HELP),
    rule_id: Optional[int] = typer.Option(None, "--rule-id", help="Show only this rule."),
    summary: bool = typer.Option(False, "--summary", help="Print only totals."),
) -> None:
    """Show each rule with its if_sid parent chain merged in. Exits 1 on errors."""
    custom, index = _load_with_ruleset(path, ruleset)
    rules = [r for r in custom.rules if rule_id is None or r.id == rule_id]
    results = flatten_all(rules, index)
    lines = flatten_summary(results) if summary else [l for f in results for l in format_flattened(f)]
    for line in lines:
        typer.echo(line)
    if rule_id is not None and not rules:
        typer.echo(f"Error: rule {rule_id} not found in {path}", err=True)
        raise typer.Exit(1)
    if custom.errors or any(f.errors for f in results):
        raise typer.Exit(1)


def _load_with_ruleset(path: Path, ruleset: Path) -> tuple[ParseResult, dict[int, Rule]]:
    """Parse the custom rules and the ruleset, build the id index, print warnings and errors.

    If path is the ruleset folder itself, it is parsed only once.
    """
    base = parse_path(ruleset)
    same = path.resolve() == ruleset.resolve()
    custom = base if same else parse_path(path)
    index, replaced = build_index(base.rules, [] if same else custom.rules)
    for text in replaced:
        typer.echo(f"WARNING {text}", err=True)
    parsed = [base] if same else [base, custom]
    for warning in [w for p in parsed for w in p.warnings]:
        typer.echo(issue_line("WARNING", warning), err=True)
    for error in [e for p in parsed for e in p.errors]:
        typer.echo(issue_line("ERROR", error), err=True)
    return custom, index


@app.command("check-fields")
def check_fields(
    wcs_fields: Path = typer.Option(
        ..., "--wcs-fields", exists=True, dir_okay=False, readable=True,
        help="Your copy of WCS fields.csv (wazuh-indexer-plugins, wcs/stateless/events/main/docs).",
    ),
) -> None:
    """Check that every WCS field named in the field map exists in fields.csv. Exits 1 if not."""
    try:
        known = load_wcs_fields(wcs_fields)
    except ValueError as err:
        typer.echo(f"Error: {err}", err=True)
        raise typer.Exit(1)
    mappings = load_field_map()
    missing = missing_wcs_fields(mappings, known)
    for item in missing:
        typer.echo(f"MISSING {item}", err=True)
    typer.echo(f"{len(mappings)} mapped 4.x fields, {len(known)} WCS fields, {len(missing)} missing")
    if missing:
        raise typer.Exit(1)


def summary_line(rule: Rule) -> str:
    """Build the one-line summary that `inspect` prints for a rule."""
    parents = [str(i) for i in rule.if_sid] + [f"group:{g}" for g in rule.if_group]
    unsupported = "; ".join(f"[{u.severity}] {u.reason}" for u in rule.unsupported)
    return (
        f"{rule.id}  level={rule.level}  parents={','.join(parents) or '-'}  "
        f"conditions={len(rule.conditions)}  mitre={','.join(rule.mitre_ids) or '-'}  "
        f"unsupported={unsupported or '-'}"
    )


def issue_line(label: str, issue: ParseIssue) -> str:
    """Format one parse error or warning for printing."""
    where = f"rule {issue.rule_id}" if issue.rule_id else "file"
    return f"{label} {issue.source_file}: {where}: {issue.reason}"


def top_reasons(rules: list[Rule], severity: str, limit: int = 10) -> list[str]:
    """The most common reasons of one severity, each counted once per rule."""
    counts = Counter(
        reason for r in rules for reason in {u.reason for u in r.unsupported if u.severity == severity}
    )
    return [f"  {count:6}  {reason}" for reason, count in counts.most_common(limit)]


def summary_lines(result: ParseResult) -> list[str]:
    """Totals for `inspect --summary`, with top blocking reasons and top notes."""
    rules = result.rules
    blocking = sum(1 for r in rules if r.has_blocking())
    clean = sum(1 for r in rules if not r.unsupported)
    return [
        f"files: {len(result.files)}",
        f"rules parsed: {len(rules)}",
        f"parse errors: {len(result.errors)}",
        f"parse warnings: {len(result.warnings)}",
        f"rules with no unsupported items: {clean}",
        f"rules with only notes: {len(rules) - clean - blocking}",
        f"rules with at least one blocking item: {blocking}",
        "top blocking reasons:",
        *top_reasons(rules, BLOCKING),
        "top notes:",
        *top_reasons(rules, NOTE),
    ]
