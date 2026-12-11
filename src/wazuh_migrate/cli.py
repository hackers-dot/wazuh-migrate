"""Command-line interface for wazuh-migrate."""

import xml.etree.ElementTree as ET
from pathlib import Path

import typer

from wazuh_migrate.models import Rule
from wazuh_migrate.parser import parse_rules_file

app = typer.Typer(help="Convert Wazuh 4.x XML rules to Wazuh 5.x Sigma-format rules.")

InputFile = typer.Argument(
    ..., exists=True, dir_okay=False, readable=True, help="Wazuh 4.x XML rules file."
)


@app.command()
def convert(
    input_file: Path = InputFile,
    out: Path = typer.Option(Path("out"), "--out", help="Folder to write converted rules to."),
) -> None:
    """Convert a Wazuh 4.x rules file (not implemented yet)."""
    typer.echo("Not implemented yet")


@app.command()
def inspect(input_file: Path = InputFile) -> None:
    """Parse a Wazuh 4.x rules file and print one summary line per rule."""
    try:
        rules = parse_rules_file(input_file)
    except (ET.ParseError, ValueError) as err:
        typer.echo(f"Error: could not parse {input_file}: {err}", err=True)
        raise typer.Exit(1)
    for rule in rules:
        typer.echo(summary_line(rule))
    typer.echo(f"{len(rules)} rule(s) parsed")


def summary_line(rule: Rule) -> str:
    """Build the one-line summary that `inspect` prints for a rule."""
    parents = [str(i) for i in rule.if_sid] + [f"group:{g}" for g in rule.if_group]
    return (
        f"{rule.id}  level={rule.level}  parents={','.join(parents) or '-'}  "
        f"conditions={len(rule.conditions)}  mitre={','.join(rule.mitre_ids) or '-'}  "
        f"unsupported={'; '.join(rule.unsupported) or '-'}"
    )
