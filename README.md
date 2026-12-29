# ShedGuard

ShedGuard is a command-line tool for building and reviewing Python services. It generates a working application, a Dockerfile and a security policy, then checks that the project still follows that policy as the code changes. You can also use it on an existing repository without replacing your application or build system.

[Install](#install) · [Start a service](#try-it-on-a-new-service) · [Check an existing project](#existing-projects) · [Git hooks](#git-hooks) · [Contribute](AGENTS.md)

## What can I use it for?

| Goal | Start here | What happens |
| --- | --- | --- |
| Start a new API, worker or CLI | `shedguard init weather-api --template fastapi` | Creates a project with an entry point, dependency inputs, a non-root container and a GitHub Actions workflow. |
| Review a service you already run | `shedguard adopt` then `shedguard scan --builtin` | Adds a policy and checks for literal debug settings, wildcard hosts, unsafe Docker defaults and missing dependency hashes. |
| Check the exact contents of a commit | `shedguard scan --staged --builtin` | Reads the Git index, including partially staged files. Your working copy stays untouched. |
| Block regressions in CI | `shedguard verify` | Compares findings with a reviewed baseline and returns a nonzero status for new blocking violations. |
| Inventory pinned dependencies | `shedguard sbom` | Emits a CycloneDX JSON inventory from `requirements.lock`. |

The [built-in rules](shedguard/checks.py) run locally. Enable Bandit for Python security checks, Gitleaks for secret detection and pip-audit for known dependency advisories. Static checks can't tell you which environment variables, permissions or network controls a deployed service actually uses.

## A bug that only exists in Git

Suppose you stage `DEBUG = True`, fix it in your editor and forget to run `git add` again. A scan of the working directory passes. The commit still contains the bug.

```console
$ shedguard scan --staged --builtin
warn      medium   CTR002 Dockerfile:1 Pin base image by digest
block     high     PY001 settings.py:1 Disable production debug mode
2 findings, 1 blocking
```

The pre-commit hook reads the Git index. You can keep editing without stashing your work.

Upgrading from Alacrity? Follow the [migration guide](MIGRATION.md).

## Install

ShedGuard runs on Python 3.10 or newer. For the container example below, use Python 3.12 on Linux. Clone the repository and create a separate environment for the verifier.

```sh
git clone https://github.com/vishnuvardhan-kumar/shedguard.git
cd shedguard
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[scan]" uv
```

In PowerShell, activate with `.venv\Scripts\Activate.ps1`. The `scan` extra installs [Bandit](https://bandit.readthedocs.io/) and [pip-audit](https://github.com/pypa/pip-audit). Install [Gitleaks](https://github.com/gitleaks/gitleaks) separately and put it on your `PATH`. The hooks have been tested with Gitleaks 8.24.2.

Keep the verifier environment active and move to an empty directory outside this checkout. The built-in check needs only the verifier and the project policy. The starter includes that policy.

## Try it on a new service

```sh
shedguard init weather-api --template fastapi
cd weather-api
shedguard scan --builtin
```

Expect one warning and one blocking finding. The starter uses a tagged Python image, and there’s no dependency lock yet. Resolve the dependencies on the target platform.

```sh
uv pip compile requirements.in --generate-hashes --no-annotate --no-header -o requirements.lock
shedguard scan --builtin
```

That clears `DEP001`. The image warning remains until you pin the base image by digest. The default policy blocks high and critical findings.

<details>
<summary>Reproduce the staged change above</summary>

Run these commands in the new `weather-api` directory, before changing the Dockerfile. No commit is needed.

```sh
git init
printf 'DEBUG = True\n' > settings.py
git add .
printf 'DEBUG = False\n' > settings.py
shedguard scan --builtin
shedguard scan --staged --builtin
```

Compare `git diff` with `git diff --cached`. Stage the fix with `git add settings.py` and rerun the second scan.

</details>

### Run the generated API

Install the locked packages in a separate application environment. From `weather-api/` run the following on the same target platform used to resolve the lock.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes --no-deps -r requirements.lock
python -m pip check
uvicorn service:app --host 127.0.0.1
```

Open [the health endpoint](http://127.0.0.1:8000/healthz). Expect `{"status":"ok"}`. Stop the server with Ctrl+C, deactivate the application environment and reactivate the verifier before scanning. For CI, set `POLICY_WHEEL_URL` and `POLICY_WHEEL_SHA256` to the location and digest of your approved verifier wheel.

### Other starters

| `--template` | Entry point | What you get |
| --- | --- | --- |
| `fastapi` | `uvicorn service:app` | A health endpoint at `/healthz` with interactive docs disabled |
| `django` | `gunicorn service:application` | HTTPS redirect and explicit hosts. Set `SERVICE_HOST` and `DJANGO_SECRET_KEY` and supply HTTPS at the WSGI boundary. |
| `cli` | `python service.py NAME` | A Typer command with one positional argument |
| `worker` | `python service.py` | A worker that reads one JSON object per line, such as `{"job_id":"batch-42"}` |

Use a separate environment for the generated app. Install the lock with `python -m pip install --require-hashes --no-deps -r requirements.lock`, then run `python -m pip check`. ShedGuard checks the lock’s format. Pip verifies the downloaded files.

For a Python library, `shedguard my_package` opens the original interactive wizard. It creates a package and an import test, with optional Git, license, virtual environment and Sphinx setup.

## Existing projects

Run `shedguard adopt` at the repository root. It writes a new `shedguard.toml` and leaves application files alone. Review the defaults before enabling hooks.

```toml
[security]
profile = "production"
fail_on = "high"
bandit = true
gitleaks = true
pip_audit = true
require_lock = true
require_non_root = true
```

For a project without a Dockerfile, set `require_non_root = false`. If you use a different lock format, set both `require_lock` and `pip_audit` to `false`. The supported format is `requirements.lock` with exact versions and SHA-256 hashes.

## Git hooks

```sh
shedguard scan --offline
shedguard hooks install
```

| When | Files checked | Checks |
| --- | --- | --- |
| Before commit | The complete Git index, including partially staged changes | Built-in rules, Bandit and Gitleaks |
| Before push | The tree at each outgoing ref tip | Configured checks and baseline comparison |
| `shedguard verify` | Working directory | Same policy as pre-push |

The hooks use the Python interpreter that installed them. Run `shedguard hooks uninstall` from that environment before moving it. ShedGuard won’t overwrite custom hooks.

**Network access.** The dependency audit queries PyPI using package names and versions. Use `scan --offline` to skip that lookup or `scan --builtin` to run only the local rules. The pre-push check covers each tip, so it won’t catch a secret added and removed between two commits.

## Reviewing findings

| Command | Output |
| --- | --- |
| `shedguard report --format json` | Findings and fingerprints before baseline comparison |
| `shedguard audit docker` | Container checks only |
| `shedguard audit dependencies` | Advisory lookup for the locked packages |
| `shedguard sbom` | CycloneDX 1.5 inventory of the lock |
| `shedguard verify --format sarif` | SARIF report with each finding’s policy status |

**Exit codes** are `0` for a pass, `1` for blocking findings and `2` for invalid input or an incomplete check.

### Introducing a baseline

On a reviewed checkout, run `shedguard baseline create`. Inspect `.shedguard-baseline.json` before committing it. The baseline counts occurrences. If you accept one finding and a second copy appears, `verify` still flags the extra copy. Use `scan` to see the full list again.

For a temporary exception, copy the fingerprint from a JSON report and add an entry to `shedguard.toml`.

```toml
[[exception]]
fingerprint = "<64-character fingerprint>"
reason = "Remove when the legacy worker is retired, issue 123"
expires = "2027-01-31"
```

An expired exception stops verification until you remove or renew it. Critical findings cannot be waived.

### CI and limits

Protect the policy, baseline and workflow with independent review. Local hooks can be skipped. The generated GitHub Actions workflow expects `POLICY_WHEEL_URL` and `POLICY_WHEEL_SHA256` for a reviewed build of ShedGuard.

Built-in rules inspect literal Python settings and common Dockerfile instructions. A service can still override those settings at runtime. Git snapshots reject symlinks and submodules. Scans need temporary disk space for a copy of the project.

[Rules](shedguard/checks.py) · [Git snapshots](shedguard/snapshot.py) · [Contributing](AGENTS.md) · [MIT license](LICENSE)
