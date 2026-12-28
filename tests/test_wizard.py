import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shedguard.cli import main


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("shedguard.wizard.git_default", lambda field: "")


def answer(monkeypatch, *answers):
    replies = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _: next(replies, ""))


@pytest.mark.parametrize("license_id", ["mit", "apache", "gpl3", ""])
def test_package(monkeypatch, license_id):
    answer(
        monkeypatch,
        "1.2.0",
        'Quotes " and backslash \\',
        "Dev",
        "dev@example.org",
        license_id,
    )
    assert main(["sample"]) == 0
    package = Path("sample")
    ast.parse((package / "setup.py").read_text())
    assert (package / "LICENSE").exists() == bool(license_id)
    if license_id:
        assert "[@fullname]" not in (package / "LICENSE").read_text(encoding="utf8")
    assert "sample" in (package / "README.rst").read_text()
    assert (package / ".gitignore").is_file()
    assert (package / "sample/core.py").is_file()
    subprocess.run(
        [sys.executable, "-m", "unittest", "discover"], cwd=package, check=True
    )


def test_git_and_environment(monkeypatch):
    answer(monkeypatch, "", "", "", "", "", "y", "y", "env")
    assert main(["example"]) == 0
    assert Path("example/.git").is_dir()
    assert Path("example/env/pyvenv.cfg").exists()


@pytest.mark.parametrize("env", ["../outside", "tests", ".git", "example"])
def test_invalid_environment(monkeypatch, env):
    answer(monkeypatch, "", "", "", "", "", "n", "y", env)
    assert main(["example"]) == 2
    assert not os.listdir()


def test_preserve_existing_project():
    Path("example").mkdir()
    Path("example/keep").touch()
    assert main(["example"]) == 2
    assert Path("example/keep").exists()


def test_cancel(monkeypatch):
    def cancel(prompt):
        raise EOFError

    monkeypatch.setattr("builtins.input", cancel)
    assert main(["example"]) == 130
    assert not os.listdir()
