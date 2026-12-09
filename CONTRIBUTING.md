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
- Update the README when setup, configuration, or security behavior changes.
- Do not include real credentials, production data, or database files.
- Call out security assumptions and limitations explicitly.
