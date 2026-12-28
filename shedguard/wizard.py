"""Interactive package scaffolding for the original single-name command."""

import keyword
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

from .scaffold import write_project

STARTERS = Path(__file__).with_name("starters")
LICENSES = {"mit": "MIT_LICENSE", "apache": "APACHE2_LICENSE", "gpl3": "GPL_LICENSE"}


def git_default(field):
    if not shutil.which("git"):
        return ""
    result = subprocess.run(
        ["git", "config", "--get", field], capture_output=True, text=True
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def ask(prompt, default=""):
    suffix = f" [{default}]" if default else ""
    return input(prompt + suffix + ": ").strip() or default


def wizard(name):
    if (
        not name.isidentifier()
        or not name.isascii()
        or keyword.iskeyword(name)
        or name.casefold() in {"tests", "docs"}
        or Path(name).is_reserved()
    ):
        raise ValueError("Choose a valid Python package name")
    if os.path.lexists(name):
        raise FileExistsError(name)

    version = ask("Version", "0.1.0")
    description = ask("Description")
    author = ask("Author", git_default("user.name"))
    email = ask("Email", git_default("user.email"))
    license_id = ask("License (mit/apache/gpl3 or blank)").lower()
    if license_id and license_id not in LICENSES:
        raise ValueError("Unknown license")
    use_git = ask("Initialize Git?", "n").lower() in ("y", "yes")
    env = ""
    if ask("Create a virtual environment?", "n").lower() in ("y", "yes"):
        env = ask("Environment folder", ".venv")
        if (
            Path(env).name != env
            or env in (".", "..")
            or Path(env).is_reserved()
            or ":" in env
            or env.endswith((" ", "."))
            or "\\" in env
        ):
            raise ValueError("Choose a single folder name")
    docs = bool(shutil.which("sphinx-quickstart")) and ask(
        "Create Sphinx docs?", "n"
    ).lower() in ("y", "yes")

    # Quote metadata as data, including an author's quotes and backslashes.
    fields = {"name": name, "version": version, "description": description}
    if author or email:
        fields["author"] = author
        fields["author_email"] = email
    arguments = "".join(f"    {key}={value!r},\n" for key, value in fields.items())
    files = {
        f"{name}/__init__.py": "",
        f"{name}/core.py": "",
        f"{name}/lib.py": "",
        "tests/__init__.py": "",
        "tests/test_lib.py": f"import unittest\n\n\nclass PackageTest(unittest.TestCase):\n    def test_import(self):\n        import {name}\n        self.assertEqual({name}.__name__, {name!r})\n",
        "README.rst": f"{name}\n{'=' * len(name)}\n\n{description}\n",
        ".gitignore": (STARTERS / "gitignore.txt").read_text(encoding="utf8")
        + (f"\n/{env}/\n" if env else ""),
        "setup.py": "from setuptools import setup\n\nsetup(\n"
        + arguments
        + f"    packages=[{name!r}],\n)\n",
        "requirements.txt": "",
        "Makefile": "test:\n\tpython -m unittest discover\n",
    }
    if license_id:
        license_text = (STARTERS / LICENSES[license_id]).read_text(encoding="utf8")
        files["LICENSE"] = license_text.replace(
            "[@year]", str(date.today().year)
        ).replace("[@fullname]", author)
        files["MANIFEST.in"] = "include LICENSE\n"
    if env and env.casefold() in {
        name.casefold(),
        "tests",
        "docs",
        ".git",
        *(p.casefold() for p in files),
    }:
        raise ValueError("Environment folder conflicts with the project layout")
    write_project(name, files)
    # venv scripts embed absolute paths, so create them after the final rename.
    if use_git:
        subprocess.run(["git", "init"], cwd=name, check=True)
    if env:
        subprocess.run([sys.executable, "-m", "venv", "--", env], cwd=name, check=True)
    if docs:
        subprocess.run(
            [
                "sphinx-quickstart",
                "-q",
                "-p",
                name,
                "-a",
                author or name,
                "-v",
                version,
                "docs",
            ],
            cwd=name,
            check=True,
        )
    print(f"Created {name}/")
