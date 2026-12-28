"""Scanner adapters. Errors never become a passing scan."""

import json
import subprocess
import tempfile
from pathlib import Path

from .checks import Finding, locked


def run(root, name, *args):
    # Exclude the working directory from executable discovery on Windows.
    import os

    directories = [
        s
        for s in os.get_exec_path()
        if Path(s).is_absolute() and Path(s).resolve() != Path.cwd()
    ]
    program = next(
        (
            str(p)
            for s in directories
            if (p := Path(s) / (name + (".exe" if os.name == "nt" else ""))).is_file()
            and os.access(p, os.X_OK)
        ),
        None,
    )
    if not program:
        raise ValueError(f"Missing scanner: {name}")
    result = subprocess.run(
        [program, *args], cwd=root, capture_output=True, timeout=180
    )
    if result.returncode not in (0, 1):
        raise ValueError(f"{name} failed with exit {result.returncode}")
    return result


def external(root, settings, offline):
    if settings["bandit"]:
        proc = run(root, "bandit", "-r", ".", "-f", "json", "--ignore-nosec")
        report = json.loads(proc.stdout)
        if report["errors"] or (proc.returncode and not report["results"]):
            raise ValueError("Bandit scan incomplete")
        for item in report["results"]:
            yield Finding(
                item["test_id"],
                Path(item["filename"]).as_posix(),
                item["line_number"],
                item["test_name"].replace("_", " "),
                item["issue_severity"].lower(),
                item["code"],
            )
    if settings["gitleaks"]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "results.json"
            proc = run(
                root,
                "gitleaks",
                "dir",
                ".",
                "--redact",
                "--report-format",
                "json",
                "--report-path",
                str(path),
            )
            rows = json.loads(path.read_bytes()) or []
            if proc.returncode and not rows:
                raise ValueError("Gitleaks scan incomplete")
            for row in rows:
                yield Finding(
                    "SECRET/" + row["RuleID"],
                    row["File"],
                    row["StartLine"],
                    "Possible committed secret",
                    "critical",
                    str(row["StartLine"]),
                )
    if not offline and settings["pip_audit"]:
        if not locked(root):
            raise ValueError("pip-audit needs a valid requirements.lock")
        proc = run(
            root,
            "pip-audit",
            "--strict",
            "--no-deps",
            "--disable-pip",
            "-r",
            "requirements.lock",
            "-f",
            "json",
        )
        deps = json.loads(proc.stdout)["dependencies"]
        if (
            not deps
            or any("skip_reason" in dep for dep in deps)
            or (proc.returncode and not any(d["vulns"] for d in deps))
        ):
            raise ValueError("Dependency audit incomplete")
        for dep in deps:
            for vuln in dep["vulns"]:
                yield Finding(
                    vuln["id"],
                    "requirements.lock",
                    1,
                    dep["name"] + "==" + dep["version"] + " has a known advisory",
                )


def sbom(root):
    if not locked(root):
        raise ValueError("Invalid requirements.lock")
    components = []
    for line in (
        (root / "requirements.lock")
        .read_text()
        .replace(chr(92) + "\n", " ")
        .splitlines()
    ):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        package, *hashes = line.split()
        name, version = package.split("==")
        components.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "hashes": [
                    {"alg": "SHA-256", "content": h.split(":")[1]} for h in hashes
                ],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }
