# Working on ShedGuard

This branch is for local review. Build, run and test inside disposable directories.
Preserve the user's existing work. Do not push, rename, publish a release or change remote settings without explicit approval.
Use the configured Git identity. Omit assistant attribution and co-author trailers.

## Development loop

1. Read `README.md` and `git status --short --branch`. Use Python 3.12 in a dedicated venv.
2. Install `python -m pip install -e ".[scan,test]" build`. Install Gitleaks 8.24.2 separately for full scans.
3. Run `python -m pytest -q` from a clean checkout. Legacy tests create temporary package directories. Never run them in a directory containing user projects named testpath or sample_package.
4. Run `ruff check shedguard/*.py tests` and `python -m build`. Verify the wheel in a fresh environment and run `shedguard --version`.
5. In a temporary parent run `shedguard init demo --template fastapi`, enter demo and run `shedguard scan --builtin`. Expect DEP001 until a hash lock exists. Follow the README to resolve and verify. Run `uvicorn service:app --host 127.0.0.1` inside a disposable app environment and check `GET /healthz`.
6. Install hooks only in a disposable test repo or by explicit request. Verify pre-push via the local stdin fixture in tests. No push is necessary.

## Design and review

- `cli.py` owns subcommands, exit codes, baselines and hooks. `snapshot.py` selects working tree, index or outgoing ref. `checks.py` owns rules. `engines.py` adapts scanner results. `scaffold.py` owns generated files. `core.py` and `lib.py` serve the legacy wizard.
- Do not import scanned code, evaluate user configuration, print secret values or treat scanner failure as success. Full verification queries third-party advisory data for dependency names and versions. Use offline mode for confidential inputs.
- For a new rule, include positive, negative and redaction fixtures. Keep rule IDs stable. Document intentional policy migrations. Test partial staging, baselines, malformed inputs, Windows paths and failure exits.
- Keep generated apps, credentials, reports and wheels out of commits. Review `git diff --check` and staged changes. Report exact checks, any skipped integrations and remaining risks.
