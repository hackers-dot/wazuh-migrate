# Releasing siem-rules-upgrade

Manual steps for a release (written for 0.1.0). Nothing here runs by itself.
Two ways to upload exist: **A. trusted publishing from GitHub Actions** (recommended: no password
or token is ever stored) and **B. upload from your computer with twine and an API token**. Pick one.

## 0. Before every release

1. Fill in `authors` in `pyproject.toml` (it says `TODO: maintainer name`).
2. Check that the name `siem-rules-upgrade` is still free on PyPI and TestPyPI just before the
   first upload (see the name note at the end): a PyPI name cannot be renamed later.
3. Set the version in `pyproject.toml`, move the `CHANGELOG.md` entry from "unreleased" to today's
   date, and add the screenshot `docs/img/report.png` the README refers to.
4. Run the checks locally:

   ```bash
   pip install -e ".[dev]" build twine
   pytest
   python -m build                      # creates dist/*.whl and dist/*.tar.gz
   python -m twine check --strict dist/*
   ```

5. Commit, push to `main`, and wait for the `tests` workflow to pass on all 8 jobs.

## 1. Accounts (once)

1. Create an account on **PyPI**: https://pypi.org/account/register/
2. Create a **separate** account on **TestPyPI**: https://test.pypi.org/account/register/
   (TestPyPI is a different site with its own users.)
3. Turn on **two-factor authentication** on both (Account settings → Add 2FA; an authenticator
   app or a security key). PyPI requires 2FA for uploads. Save the recovery codes offline.
4. Verify your email address on both sites.

## Option A: trusted publishing (recommended)

PyPI trusts the GitHub workflow `.github/workflows/release.yml` directly, so no token exists that
could leak.

### A1. Set up (once)

1. On GitHub, repository **Settings → Environments**: create `testpypi` and `pypi`. For `pypi`, add
   yourself as a **required reviewer**, so every PyPI upload waits for your click.
2. On **TestPyPI**: Account → Publishing → "Add a new pending publisher":
   - PyPI project name: `siem-rules-upgrade`
   - Owner: `hackers-dot`, Repository: `siem-rules-upgrade`
   - Workflow name: `release.yml`
   - Environment name: `testpypi`
3. On **PyPI**: the same form (https://pypi.org/manage/account/publishing/), with environment
   name `pypi`.

A "pending" publisher reserves nothing until the first successful upload creates the project.

### A2. Upload to TestPyPI

GitHub → **Actions → release → Run workflow** (branch `main`). It runs the tests, builds, runs
`twine check`, and uploads to TestPyPI.

### A3. Test the TestPyPI package

In a new, empty folder (not the repo):

```bash
python -m venv /tmp/wm-test && . /tmp/wm-test/bin/activate      # Windows: see below
pip install --index-url https://test.pypi.org/simple/ \
            --extra-index-url https://pypi.org/simple/ siem-rules-upgrade==0.1.0
siem-rules-upgrade --help
siem-rules-upgrade convert path/to/custom_rules.xml --ruleset path/to/ruleset/rules --auto-product --out out --html
```

Windows PowerShell: `python -m venv $env:TEMP\wm-test; & $env:TEMP\wm-test\Scripts\Activate.ps1`.
The `--extra-index-url` is needed because typer and PyYAML come from the real PyPI.
Open `out/report.html` and check that it looks right.

### A4. Upload to PyPI = create the GitHub release

1. Tag and push: `git tag -a v0.1.0 -m "siem-rules-upgrade 0.1.0" && git push origin v0.1.0`
2. GitHub → **Releases → Draft a new release** → tag `v0.1.0`, title `v0.1.0`, paste the 0.1.0
   section of `CHANGELOG.md`, tick "Set as a pre-release" if you want to signal alpha.
3. Click **Publish release**. The `release` workflow builds again and, after you approve the
   `pypi` environment, uploads to PyPI.
4. Check https://pypi.org/project/siem-rules-upgrade/ and run `pip install siem-rules-upgrade==0.1.0` in a
   fresh virtual environment.

## Option B: upload from your computer with twine

1. Create an **API token** on TestPyPI (Account settings → API tokens, scope "Entire account" for
   the very first upload, because the project does not exist yet). Never commit it, never paste it
   into an issue or chat.
2. Build and upload to TestPyPI:

   ```bash
   python -m build
   python -m twine check --strict dist/*
   python -m twine upload --repository testpypi dist/*
   # username: __token__   password: the TestPyPI token (starts with pypi-)
   ```

3. Test the install exactly as in A3.
4. Create a PyPI API token the same way and upload the **same files**:
   `python -m twine upload dist/*`
5. After the first upload, delete the account-wide tokens and create tokens scoped to the
   `siem-rules-upgrade` project only.
6. Tag and create the GitHub release as in A4 steps 1-2. (If `release.yml` is in the repo but you
   chose option B, publishing the release also starts that workflow; without a trusted publisher
   configured, its upload job fails harmlessly. You can delete `release.yml` if you use option B.)

A version can be uploaded only once. If something is wrong after the upload, fix it and release
0.1.1; you can "yank" 0.1.0 on PyPI so pip stops choosing it.

## Name and trademark note

The project was renamed from its working name to `siem-rules-upgrade`, so the package name no
longer contains the Wazuh trademark. Wazuh's
[Trademark and Brand Policy](https://wazuh.com/docs/legal-resources/Trademark_and_Brand_Policy_May_2024.pdf)
(May 2024) allows using the name "to identify Wazuh" without consent, but forbids implying
"affiliation, association, integration, certification, approval, or endorsement". So:

- Use "Wazuh" only to say what the tool works with ("for Wazuh", "Wazuh 4.x rules").
- Keep the "not affiliated with or endorsed by Wazuh, Inc." line in the README, CLI help, HTML report
  and docs. Never use the Wazuh logo.
