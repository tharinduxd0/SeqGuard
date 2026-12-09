# Contributing

Contributions to SeqGuard are welcome. Keep changes focused, document user-visible behavior, and avoid including credentials, database files, or other private data.

## Set up locally

Use Python 3.11 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Validate changes

Run the test suite before opening a pull request:

```powershell
python -m unittest discover -s tests -v
```

The GitHub Actions workflow also checks the test suite on Windows and Linux.

## Pull requests

- Explain the problem and the behavior changed.
- Add or update focused tests for behavior changes.
- Update the README when setup, configuration, security, or release behavior changes.
- Add user-visible changes to the `[Unreleased]` section of `CHANGELOG.md`.
- Do not include real credentials, production data, or database files.
- Call out security assumptions and limitations explicitly.

## Commits and releases

Use short-lived branches and focused commits. Prefix commit messages with the change type, for example `feat: add policy export`, `fix: reject expired approvals`, `docs: clarify local setup`, or `test: cover token rotation`.

SeqGuard follows semantic versioning. The canonical version is `__version__` in `version.py`; the HTTP API and MCP server both read it from there. While the project is below `1.0.0`, a minor version may include breaking changes. Patch versions are for compatible fixes.

Record changes under `[Unreleased]` as they are made. A release is prepared by running the full test suite, moving the relevant changelog entries into a dated version section, updating `version.py`, and creating a matching `vX.Y.Z` Git tag and GitHub Release. Mark releases as pre-release until `1.0.0`. Version numbers advance when a release is prepared, not on every commit.
