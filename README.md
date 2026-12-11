# wazuh-migrate

A command-line tool that converts Wazuh 4.x XML custom rules into Wazuh 5.x Sigma-format rules (WCS field names).

**Status: early development**

## Install for development

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```
