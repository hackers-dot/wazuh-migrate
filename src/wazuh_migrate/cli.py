"""Command-line interface for wazuh-migrate."""

from pathlib import Path

import typer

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


@app.callback()
def main() -> None:
    """Keep 'convert' as a named subcommand (Typer flattens single-command apps)."""
