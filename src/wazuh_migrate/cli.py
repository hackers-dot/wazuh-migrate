"""Command-line interface for wazuh-migrate."""

from collections import Counter
from pathlib import Path

import typer

from wazuh_migrate.models import Rule, RuleError
from wazuh_migrate.parser import parse_path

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
) -> None:
    """Parse rules and print one line per rule (or totals with --summary). Exits 1 on errors."""
    files, rules, errors = parse_path(path)
    lines = summary_lines(files, rules, errors) if summary else [summary_line(r) for r in rules]
    for line in lines:
        typer.echo(line)
    if not summary:
        typer.echo(f"{len(rules)} rule(s) parsed from {len(files)} file(s)")
    for error in errors:
        typer.echo(error_line(error), err=True)
    if errors:
        raise typer.Exit(1)


def summary_line(rule: Rule) -> str:
    """Build the one-line summary that `inspect` prints for a rule."""
    parents = [str(i) for i in rule.if_sid] + [f"group:{g}" for g in rule.if_group]
    return (
        f"{rule.id}  level={rule.level}  parents={','.join(parents) or '-'}  "
        f"conditions={len(rule.conditions)}  mitre={','.join(rule.mitre_ids) or '-'}  "
        f"unsupported={'; '.join(rule.unsupported) or '-'}"
    )


def error_line(error: RuleError) -> str:
    """Format one parse error for printing."""
    where = f"rule {error.rule_id}" if error.rule_id else "file"
    return f"ERROR {error.source_file}: {where}: {error.reason}"


def summary_lines(files: list[Path], rules: list[Rule], errors: list[RuleError]) -> list[str]:
    """Totals for `inspect --summary`, plus the 10 most common unsupported reasons."""
    # Count each reason once per rule, so one rule with a repeated tag is not counted twice.
    reasons = Counter(reason for r in rules for reason in set(r.unsupported))
    lines = [
        f"files: {len(files)}",
        f"rules parsed: {len(rules)}",
        f"parse errors: {len(errors)}",
        f"rules with unsupported items: {sum(1 for r in rules if r.unsupported)}",
        "top unsupported reasons:",
    ]
    lines += [f"  {count:6}  {reason}" for reason, count in reasons.most_common(10)]
    return lines
