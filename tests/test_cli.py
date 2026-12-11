"""Tests for the wazuh-migrate CLI."""

from typer.testing import CliRunner

from wazuh_migrate.cli import app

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
