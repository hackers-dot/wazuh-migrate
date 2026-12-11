"""Command-line interface for wazuh-migrate."""

from collections import Counter
from pathlib import Path
from typing import Optional

import typer

from wazuh_migrate.models import BLOCKING, NOTE, ParseIssue, ParseResult, Rule
from wazuh_migrate.fieldmap import load_field_map, load_wcs_fields, missing_wcs_fields
from wazuh_migrate.flatten import build_index, flatten_all, flatten_summary, format_flattened
from wazuh_migrate.parser import parse_path
from wazuh_migrate.patterns import pattern_report
from wazuh_migrate.scope import DEFAULT_REGEX_TYPE, scope_lines

app = typer.Typer(help="Convert Wazuh 4.x XML rules to Wazuh 5.x Sigma-format rules.")


@app.command()
def convert(
    input_file: Path = typer.Argument(
        ..., exists=True, dir_okay=False, readable=True, help="Wazuh 4.x XML rules file."
    ),
    out: Path = typer.Option(Path("out"), "--out", help="Folder to write converted rules to."),
) -> None:
    """Convert a Wazuh 4.x rules file (not implemented yet)."""
    typer.echo("Not implemented yet")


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
        ..., "--ruleset", exists=True, file_okay=False, readable=True,
        help="Wazuh 4.x rules folder with the parent rules, e.g. a copy of /var/ossec/ruleset/rules.",
    ),
    rule_id: Optional[int] = typer.Option(None, "--rule-id", help="Show only this rule."),
    summary: bool = typer.Option(False, "--summary", help="Print only totals."),
) -> None:
    """Show each rule with its if_sid parent chain merged in. Exits 1 on errors."""
    base = parse_path(ruleset)
    same = path.resolve() == ruleset.resolve()
    custom = base if same else parse_path(path)
    index, replaced = build_index(base.rules, [] if same else custom.rules)
    rules = [r for r in custom.rules if rule_id is None or r.id == rule_id]
    results = flatten_all(rules, index)
    lines = flatten_summary(results) if summary else [l for f in results for l in format_flattened(f)]
    for line in lines:
        typer.echo(line)
    for text in replaced:
        typer.echo(f"WARNING {text}", err=True)
    parsed = [base] if same else [base, custom]
    for warning in [w for p in parsed for w in p.warnings]:
        typer.echo(issue_line("WARNING", warning), err=True)
    for error in [e for p in parsed for e in p.errors]:
        typer.echo(issue_line("ERROR", error), err=True)
    if rule_id is not None and not rules:
        typer.echo(f"Error: rule {rule_id} not found in {path}", err=True)
        raise typer.Exit(1)
    if custom.errors or any(f.errors for f in results):
        raise typer.Exit(1)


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
