# ShedGuard

ShedGuard checks Python settings, container users and dependency locks. Its Git hooks scan the exact files being committed or pushed.

This checkout contains the 2.0 development version. [Migrating from Alacrity](MIGRATION.md)

## First run

Use Python 3.10+ and an isolated virtual environment. Install [Gitleaks](https://github.com/gitleaks/gitleaks) 8.24.2 or a compatible v8 binary on PATH for secret scanning.

```sh
python -m pip install -e ".[scan,test]" uv
shedguard init payments-api --template fastapi --dry-run
shedguard init payments-api --template fastapi
cd payments-api
shedguard scan --builtin
```

The first scan deliberately flags the missing dependency lock. Generate it for the deployment platform (the sample image uses Linux and Python 3.12).

```sh
uv pip compile requirements.in --generate-hashes --no-annotate --no-header -o requirements.lock
shedguard verify
shedguard sbom > inventory.cdx.json
```

| Starter | Entry point | Contract |
| --- | --- | --- |
| fastapi | `uvicorn service:app` | GET /healthz, no interactive docs |
| django | `gunicorn service:application` | Set DJANGO_SECRET_KEY and SERVICE_HOST. Supply HTTPS at the WSGI boundary. |
| cli | `python service.py NAME` | Typed command argument |
| worker | `python service.py` | One validated JSON job per line, e.g. `{"job_id":"batch-42"}` |

Keep the verifier in its own environment. To run the app, use a separate venv and install `python -m pip install --require-hashes --no-deps -r requirements.lock` followed by `python -m pip check`. The Dockerfile uses a numeric non-root user and an allowlisted context. Replace the base image tag with an approved digest before deployment.

## Interactive package wizard

Run `shedguard my_package` for a library with setup.py, an import test and optional license, Git, virtual environment and Sphinx documentation. This command creates a package without a service policy. Use `init` for the application starters above.

## Adopt an existing repository

```sh
shedguard adopt
shedguard scan --offline
shedguard hooks install
shedguard verify --format sarif > security.sarif
shedguard hooks uninstall
```

Adoption writes only a new `shedguard.toml`. Existing files and custom hooks are preserved.
Use the generated policy as a starting point. Set both `require_lock` and `pip_audit` to false for a project without a supported lock. Use `require_non_root = false` for a project without a container.

```mermaid
flowchart LR
  A[Working tree] --> D[Policy checks]
  B[Commit index] --> D
  C[Outgoing ref tips] --> D
  D --> E[Bandit + Gitleaks]
  E --> F[Online dependency audit]
  F --> G[Report and exit status]
```

| Command | Scope |
| --- | --- |
| `scan --builtin` | Local AST, Dockerfile, sensitive filenames and hash-lock syntax |
| `scan --staged --offline` | Commit hook. Exact index snapshot, Bandit and Gitleaks, no advisory lookup |
| `verify` | Configured checks with reviewed baseline. Pre-push reads each outgoing tip, including partial branches |
| `report --format json` | Full findings without baseline acceptance. Also supports text and SARIF |
| `audit docker` / `audit dependencies` | Focused container checks or online dependency audit |
| `sbom` | CycloneDX 1.5 inventory of locked artifacts, not a runtime inventory |

**Exit codes** — 0 passed the selected policy, 1 blocking findings, 2 incomplete verification or invalid input. The default threshold is high. Advisory queries expose package names and versions to PyPI. No application source is required by the advisory service.

### Reviewing drift

Use `shedguard baseline create` only on a trusted, reviewed checkout. The command records fingerprints including occurrence counts and refuses to overwrite an existing baseline. Review all findings first. A duplicate of an accepted finding blocks again. Critical findings cannot be waived. Run `scan` for a fresh view of all debt. An exception is scoped to a fingerprint and expires after the given day.

```toml
[[exception]]
fingerprint = "<replace with the 64-character fingerprint from a JSON report>"
reason = "Temporary compatibility exception, issue 123"
expires = "2027-01-31"
```

Protect changes to policy, exceptions, workflow, scanner configuration and baseline through required independent review. Hooks can be bypassed. Use a required CI check with trusted configuration. The generated workflow needs a reviewed wheel URL and SHA-256 repository variable, see the generated README. No release is published automatically.

### Boundaries

Checks cover literal settings, common Dockerfile forms and exact requirements pins with SHA-256 hashes. They do not prove runtime security, verify the deployed image, or support every requirements directive. Pip enforces hashes at installation. Local scans omit virtual environments, tool caches and Git metadata. Snapshot verification rejects symlinks and submodules. Run on trusted repositories with trusted scanner binaries. Large repositories incur temporary disk and Git object read costs.

[Contributor instructions](AGENTS.md) · [Bandit](https://bandit.readthedocs.io/) · [pip-audit](https://github.com/pypa/pip-audit)
