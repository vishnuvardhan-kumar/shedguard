import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shedguard.checks import POLICY
from shedguard.cli import main


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def project():
    Path("shedguard.toml").write_text(POLICY.replace(" = true", " = false"))
    Path("app.py").write_text("DEBUG = False")


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


@pytest.mark.parametrize("template", ["fastapi", "django", "worker", "cli"])
def test_init(template):
    args = ["init", "my-app", "--template", template]
    assert main(args + ["--dry-run"]) == 0
    assert not Path("my-app").exists()
    assert main(args) == 0
    assert main(args) == 2
    os.chdir("my-app")
    compile(Path("service.py").read_text(), "service.py", "exec")
    assert main(["scan", "--builtin"]) == 1
    Path("requirements.lock").write_text("demo==1 --hash=sha256:" + "a" * 64)
    assert main(["scan", "--builtin"]) == 0


def test_no_directory_escape():
    assert main(["init", "../invalid"]) == 2
    assert main(["adopt"]) == 0
    assert main(["adopt"]) == 2


def test_baseline_counts_duplicates_and_changes():
    project()
    p = Path("app.py")
    p.write_text("DEBUG=True\n")
    assert main(["baseline", "create"]) == 0
    assert main(["baseline", "create"]) == 2
    p.write_text("\nDEBUG = True\n")
    assert main(["verify"]) == 0
    p.write_text("DEBUG=True\nDEBUG=True\n")
    assert main(["verify"]) == 1
    p.write_text("ALLOWED_HOSTS=['*']")
    assert main(["verify"]) == 1


def test_no_secret_in_reports(capsys):
    project()
    Path("app.py").write_text("SECRET_KEY='demo-private-value'")
    for fmt in ("json", "sarif"):
        assert main(["report", "--format", fmt]) == 1
        output = capsys.readouterr().out
        assert "demo-private-value" not in output
        assert "PY004" in output and json.loads(output)


def test_expiry(capsys):
    project()
    Path("app.py").write_text("DEBUG=True")
    assert main(["scan", "--format", "json"]) == 1
    key = json.loads(capsys.readouterr().out)[0]["fingerprint"]
    policy = Path("shedguard.toml")
    policy.write_text(
        policy.read_text()
        + f'\n[[exception]]\nfingerprint="{key}"\nreason="test"\nexpires="2099-01-01"'
    )
    assert main(["verify"]) == 0
    policy.write_text(policy.read_text().replace("2099", "2001"))
    assert main(["verify"]) == 2


def test_git_index_and_push(monkeypatch):
    import io

    project()
    git("init", "-q")
    p = Path("app.py")
    p.write_text("DEBUG=True")
    git("add", ".")
    p.write_text("DEBUG=False")
    assert main(["scan", "--staged"]) == 1
    assert main(["scan"]) == 0
    # Feed a local tree object to the hook without contacting a remote.
    tree = git("write-tree")
    git("add", ".")
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(f"refs/heads/test {tree} refs/heads/test {'0' * 40}\n"),
    )
    assert main(["verify", "--pushed"]) == 1
    assert main(["hooks", "install"]) == 0
    assert main(["hooks", "uninstall"]) == 0
    hook = Path(".git/hooks/pre-commit")
    hook.write_text("custom")
    assert main(["hooks", "install"]) == 2
    assert hook.read_text() == "custom"


def test_multistage():
    project()
    p = Path("shedguard.toml")
    p.write_text(
        p.read_text().replace("require_non_root = false", "require_non_root = true")
    )
    docker = Path("Dockerfile")
    docker.write_text("FROM python\nUSER 1001\nFROM python\nUSER 0:1\n")
    assert main(["audit", "docker"]) == 1
    docker.write_text("FROM python\nUSER 10001:10001")
    assert main(["audit", "docker"]) == 0


def test_scanner_failure(monkeypatch):
    project()
    Path("shedguard.toml").write_text(POLICY)
    monkeypatch.setenv("PATH", "")
    assert main(["verify"]) == 2


def test_bad_source_fails_closed():
    project()
    Path("app.py").write_text("if")
    assert main(["verify"]) == 2


def test_lock_and_sbom(capsys):
    Path("requirements.lock").write_text("demo>=2")
    assert main(["sbom"]) == 2
    Path("requirements.lock").write_text("demo==2 --hash=sha256:" + "f" * 64)
    assert main(["sbom"]) == 0
    assert json.loads(capsys.readouterr().out)["components"][0]["version"] == "2"


def test_migrate_legacy_files_without_resetting_debt():
    project()
    Path("app.py").write_text("DEBUG=True")
    assert main(["baseline", "create"]) == 0
    Path("shedguard.toml").rename("alacrity.toml")
    Path(".shedguard-baseline.json").rename(".alacrity-baseline.json")
    assert main(["adopt"]) == 2
    assert not Path("shedguard.toml").exists()
    Path("alacrity.toml").rename("shedguard.toml")
    assert main(["verify"]) == 2
    Path(".alacrity-baseline.json").rename(".shedguard-baseline.json")
    assert main(["verify"]) == 0
    assert main(["scan"]) == 1


def test_explicit_docker_audit_ignores_unrelated_python(capsys):
    project()
    Path("app.py").write_text("if")
    Path("Dockerfile").write_text("FROM python\nUSER root")
    assert main(["audit", "docker"]) == 1
    assert "CTR001" in capsys.readouterr().out


def test_git_batch_preserves_binary_blobs_and_spaces():
    from shedguard.snapshot import snapshot

    git("init", "-q")
    data = {"empty": b"", "a b.bin": bytes(range(256)) * 1024, "after": b"last\n"}
    for filename, content in data.items():
        Path(filename).write_bytes(content)
    git("-c", "core.autocrlf=false", "add", ".")
    with snapshot(True) as root:
        for filename, content in data.items():
            assert (root / filename).read_bytes() == content


@pytest.mark.parametrize("malformed", ["not-json", "{}", "null"])
def test_incomplete_secret_report_fails_closed(monkeypatch, malformed):
    from shedguard import engines

    project()
    p = Path("shedguard.toml")
    p.write_text(p.read_text().replace("gitleaks = false", "gitleaks = true"))

    def scanner(root, name, *args):
        Path(args[-1]).write_text(malformed)
        return subprocess.CompletedProcess([], 0)

    monkeypatch.setattr(engines, "run", scanner)
    assert main(["verify"]) == 2
