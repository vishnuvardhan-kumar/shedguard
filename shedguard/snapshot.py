"""Scan the exact index on commit, including partially staged files."""

import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args])


@contextmanager
def snapshot(staged, revision=None):
    with tempfile.TemporaryDirectory(prefix="policy-") as tmp:
        root = Path(tmp)
        if staged or revision:
            if git("rev-parse", "--show-prefix").strip():
                raise ValueError("Run from the repository root")
            records = (
                git("ls-tree", "-rz", revision)
                if revision
                else git("ls-files", "--stage", "-z")
            ).split(b"\0")
            for record in records:
                if not record:
                    continue
                meta, path = record.split(b"\t", 1)
                mode, oid, stage = meta.decode().split()
                if revision:
                    oid, stage = stage, "0"
                dest = root / path.decode()
                if (
                    mode not in ("100644", "100755")
                    or stage != "0"
                    or not dest.resolve().is_relative_to(root.resolve())
                ):
                    raise ValueError(f"Unsupported index entry: {path!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(git("cat-file", "blob", oid))
        else:

            def ignore(directory, names):
                return set(names) & {
                    ".git",
                    ".venv",
                    "venv",
                    "__pycache__",
                    ".tox",
                    ".pytest_cache",
                    ".ruff_cache",
                    "node_modules",
                }

            shutil.copytree(".", root, symlinks=True, ignore=ignore, dirs_exist_ok=True)
            if any(p.is_symlink() for p in root.rglob("*")):
                raise ValueError("Symlinks are unsupported in verification snapshots")
        yield root
