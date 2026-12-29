# ShedGuard contributor guide

ShedGuard generates Python service starters and checks projects against a repository policy. The verifier runs from the **target project root**. Development commands run from the **ShedGuard checkout**. Use separate directories so a test never installs hooks, writes a baseline or creates a project in a user's working tree.

## Build a development environment

Start with `git status --short --branch`. Preserve unrelated changes. Use Python 3.12 for development. The [test matrix](.github/workflows/python-package.yml) covers 3.10, 3.12 and 3.13 on Linux and Windows.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[scan,test]" build uv
shedguard --version
python -m pytest -q
python -m ruff check shedguard tests
python -m build
```

On Windows use `.venv\Scripts\Activate.ps1`. Install Gitleaks separately on PATH for external secret checks. The generated workflow uses v8.24.2. Install the built wheel in a fresh environment outside the checkout, run `shedguard --version` and generate a starter there to catch missing package data. The publishing workflow prepares artifacts only.

## Use the installed command

Run the following from a disposable parent directory with the verifier environment active. Do not use a directory named after an existing project.

```sh
shedguard init weather-api --template fastapi --dry-run
shedguard init weather-api --template fastapi
cd weather-api
shedguard scan --builtin
```

The initial scan should block on `DEP001` and warn on `CTR002`. On the intended Linux Python 3.12 target generate a lock and repeat the check.

```sh
uv pip compile requirements.in --generate-hashes --no-annotate --no-header -o requirements.lock
shedguard scan --builtin
```

A tagged image still warns. For a runtime smoke test, install the generated lock in a separate app environment with `python -m pip install --require-hashes --no-deps -r requirements.lock` and run `python -m pip check`. For the FastAPI starter run `uvicorn service:app --host 127.0.0.1` and check `GET /healthz`. Stop the process after testing. Other entry points are in the [starter table](README.md#other-starters).

For an existing project, inspect `shedguard.toml` first. `shedguard adopt` creates a policy only when absent. If legacy files exist, follow [MIGRATION.md](MIGRATION.md). Run `shedguard scan --builtin --format json` before changing policy. If an application uses a different lock format or has no Dockerfile, review the [policy switches](README.md#existing-projects) with its owner.

| Command | Inputs and side effects |
| --- | --- |
| `scan --builtin` | Local rules on the working tree. No external scanner required. |
| `scan --staged --offline` | Complete index snapshot. Configured Bandit and Gitleaks checks still run. |
| `verify` | Current tree with reviewed baseline counts. Configured dependency audit may query PyPI. |
| `report --format sarif` | Machine-readable findings. Keep reports outside the target tree. |
| `baseline create` | Creates a reviewable baseline. Never regenerate it to suppress a failure. |
| `hooks install` | Writes managed Git hooks. Use a disposable repo or explicit permission. Remove with `hooks uninstall` from the same environment. |

The commands above follow `shedguard`. Exit 0 means no blocking findings, 1 means blocked, 2 means invalid input or an incomplete check, and 130 means interrupted. A missing scanner is a failed check. Full audits may send package names and versions to PyPI. Avoid networked checks on confidential manifests without permission.

## Change the implementation

| Surface | Code and contract | Tests |
| --- | --- | --- |
| Rules and settings | [checks.py](shedguard/checks.py) parses literals and validates policy keys. Never import the project being inspected. | [Security](tests/test_security.py) |
| Git and CLI | [snapshot.py](shedguard/snapshot.py) materializes Git objects. [cli.py](shedguard/cli.py) manages hooks, exception precedence, reports and exits. | Test partial staging, unmerged entries, unsupported modes and each outgoing tip. Use local stdin fixtures. |
| External scanners | [engines.py](shedguard/engines.py) runs tools and maps their results. Keep credentials and raw evidence out of reports. | Cover unavailable tools, nonzero exits, malformed output and redaction. |
| Application templates | [scaffold.py](shedguard/scaffold.py) emits files, Docker build inputs and CI. | [Starter tests](tests/test_starters.py), generated project smoke test |
| Interactive package wizard | [wizard.py](shedguard/wizard.py) and [packaged resources](shedguard/starters/) | [Wizard tests](tests/test_wizard.py), wheel install |

A fingerprint includes rule ID, path, severity, message and evidence. Changing any of these can reopen accepted findings. Baselines consume one count per occurrence. Critical findings cannot be waived. Test duplicate occurrences, expiry and the difference between `scan` and `verify` when changing this logic.

## Before opening a pull request

Add a failing example and a passing control for new behavior. Run focused tests, then the full suite, lint and build above. Check `git diff --check` and staged files for generated projects, credentials, reports and wheels. Describe the failure, expected CLI output and test coverage in the pull request against `master`. Include migration steps for changes to policy or output formats. Leave publishing and changes to a user's Git hooks to a separately authorized operation.
