"""Use exact Git objects for hooks, including partially staged files."""

import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
)


def git(*args):
    return subprocess.check_output(["git", *args])


def tracked_files(revision):
    if git("rev-parse", "--show-prefix").strip():
        raise ValueError("Run from the repository root")
    listing = (
        git("ls-tree", "-rz", revision)
        if revision
        else git("ls-files", "--stage", "-z")
    )
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, middle, last = meta.split()
        if mode not in {b"100644", b"100755"} or (not revision and last != b"0"):
            raise ValueError(f"Unresolved or unsupported Git entry: {path!r}")
        yield path.decode(), last if revision else middle


def checkout(root, revision):
    files = list(tracked_files(revision))
    # A file for stdin avoids a pipe deadlock while Git streams large blobs.
    with tempfile.TemporaryFile() as requests:
        for _, oid in files:
            requests.write(oid + b"\n")
        requests.seek(0)
        with subprocess.Popen(
            ["git", "cat-file", "--batch"], stdin=requests, stdout=subprocess.PIPE
        ) as proc:
            stream = proc.stdout
            for path, oid in files:
                dest = root / path
                if not dest.resolve().is_relative_to(root):
                    raise ValueError(f"Invalid Git path: {path}")
                ident, kind, size = stream.readline().split()
                if ident != oid or kind != b"blob":
                    raise ValueError(f"Unexpected Git object for {path}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as output:
                    remaining = int(size)
                    while remaining:
                        chunk = stream.read(min(remaining, 65536))
                        if not chunk:
                            raise ValueError(f"Incomplete Git object for {path}")
                        output.write(chunk)
                        remaining -= len(chunk)
                if stream.read(1) != b"\n":
                    raise ValueError(f"Missing Git object delimiter for {path}")
            if proc.wait():
                raise ValueError("Git snapshot failed")


@contextmanager
def snapshot(staged, revision=None):
    with tempfile.TemporaryDirectory(prefix="shedguard-") as tmp:
        root = Path(tmp).resolve()
        if staged or revision:
            checkout(root, revision)
        else:
            if root.is_relative_to(Path.cwd()):
                raise ValueError("Choose a temporary directory outside the project")
            shutil.copytree(".", root, symlinks=True, ignore=IGNORE, dirs_exist_ok=True)
            if any(p.is_symlink() for p in root.rglob("*")):
                raise ValueError("Symlinks are unsupported in verification snapshots")
        yield root
