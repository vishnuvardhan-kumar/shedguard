import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from pathlib import Path

from . import checks, engines, scaffold
from .snapshot import git, snapshot
from .version import __version__

BASE = ".shedguard-baseline.json"


def hooks(action):
    if git("rev-parse", "--show-prefix").strip():
        raise ValueError("Install at Git root")
    if (
        subprocess.run(
            ["git", "config", "--get", "core.hooksPath"], capture_output=True
        ).returncode
        != 1
    ):
        raise ValueError("Custom hooksPath configured. Chain shedguard manually.")
    folder = Path(git("rev-parse", "--git-path", "hooks").decode().strip())
    folder.mkdir(exist_ok=True, parents=True)
    files = {}
    for name, args in [
        ("pre-commit", "scan --staged --offline"),
        ("pre-push", "verify --pushed"),
    ]:
        path = folder / name
        text = (
            "#!/bin/sh\n# shedguard managed hook\nexec "
            + shlex.quote(Path(sys.executable).as_posix())
            + " -I -m shedguard "
            + args
            + "\n"
        )
        if os.path.lexists(path) and (
            path.is_symlink() or path.read_bytes() != text.encode()
        ):
            raise ValueError(f"Refusing to overwrite {path}")
        files[path] = text
    for path, text in files.items():
        if action == "install" and not path.exists():
            with path.open("xb") as f:
                f.write(text.encode())
            path.chmod(0o755)
        elif action == "uninstall":
            path.unlink(missing_ok=True)


def report(items, fmt):
    if fmt == "text":
        for f, state in items:
            print(f"{state:9} {f.severity:8} {f.rule} {f.path}:{f.line} {f.message}")
        print(f"{len(items)} findings, {sum(s == 'block' for _, s in items)} blocking")
    elif fmt == "json":
        print(json.dumps([dict(f.public(), status=s) for f, s in items], indent=2))
    else:
        results = [
            {
                "ruleId": f.rule,
                "level": {"block": "error", "warn": "warning"}.get(s, "note"),
                "message": {"text": f.message},
                "properties": {"status": s},
                "partialFingerprints": {"shedguard/v1": f.key},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
            for f, s in items
        ]
        print(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {"tool": {"driver": {"name": "shedguard"}}, "results": results}
                    ],
                }
            )
        )


def scan(args, root):
    settings, exceptions = checks.policy(root)
    items = list(checks.local(root, settings, getattr(args, "target", None)))
    if args.command == "audit":
        if args.target == "dependencies":
            items.extend(
                engines.external(
                    root,
                    dict(settings, bandit=False, gitleaks=False, pip_audit=True),
                    False,
                )
            )
    elif not args.builtin:
        items.extend(engines.external(root, settings, args.offline))
    if args.command == "baseline":
        with Path(BASE).open("x", encoding="utf8") as f:
            json.dump(sorted(i.key for i in items), f, indent=2)
        print("Review baseline before committing", file=sys.stderr)
        return 0
    accepted = Counter()
    if args.command == "verify" and (root / BASE).exists():
        keys = json.loads((root / BASE).read_bytes())
        if not isinstance(keys, list) or not all(
            isinstance(k, str) and re.fullmatch("[a-f0-9]{64}", k) for k in keys
        ):
            raise ValueError("Invalid baseline")
        accepted.update(keys)
    results = []
    for f in items:
        state = (
            "block"
            if checks.LEVELS.index(f.severity)
            >= checks.LEVELS.index(settings["fail_on"])
            else "warn"
        )
        if f.key in exceptions and f.severity != "critical":
            state = "excepted"
        elif accepted[f.key] > 0 and f.severity != "critical":
            accepted[f.key] -= 1
            state = "known"
        results.append((f, state))
    report(results, args.format)
    return int(any(s == "block" for _, s in results))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="shedguard",
        description="Scaffold a Python app or check a repository against its security policy.",
        epilog="For the interactive package wizard, run shedguard PACKAGE_NAME.",
    )
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Generate an application starter")
    init.add_argument("name")
    init.add_argument("--template", choices=scaffold.APPS, default="fastapi")
    init.add_argument("--profile", choices=["production"], default="production")
    init.add_argument("--dry-run", action="store_true")
    sub.add_parser("adopt", help="Create a policy in this project")
    sub.add_parser("sbom", help="Print a CycloneDX inventory")
    sub.add_parser("hooks", help="Manage local Git hooks").add_argument(
        "action", choices=["install", "uninstall"]
    )
    commands = {
        "scan": "Check files without accepting baseline debt",
        "verify": "Block new violations against the reviewed baseline",
        "baseline": "Record current findings for review",
        "report": "Export findings as text, JSON or SARIF",
        "audit": "Check a container or dependency lock",
    }
    for name, description in commands.items():
        cmd = sub.add_parser(name, help=description)
        cmd.add_argument("--format", choices=["text", "json", "sarif"], default="text")
        cmd.add_argument("--staged", action="store_true")
        if name == "scan":
            cmd.add_argument(
                "--offline", action="store_true", help="Skip network advisory lookups"
            )
            cmd.add_argument(
                "--builtin", action="store_true", help="Only run local built-in checks"
            )
        if name == "baseline":
            cmd.add_argument("action", choices=["create"])
        if name == "audit":
            cmd.add_argument("target", choices=["dependencies", "docker"])
    sub.choices["verify"].add_argument(
        "--pushed", action="store_true", help=argparse.SUPPRESS
    )
    p.set_defaults(builtin=False, offline=False)
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv and argv[0] not in sub.choices and not argv[0].startswith("-"):
            from .wizard import wizard

            if len(argv) != 1:
                p.error("Interactive usage: shedguard PACKAGE_NAME")
            wizard(argv[0])
            return 0
        args = p.parse_args(argv)
        if args.command == "init":
            scaffold.generate(args.name, args.template, args.dry_run)
        elif args.command == "adopt":
            if (
                Path("alacrity.toml").exists()
                or Path(".alacrity-baseline.json").exists()
            ):
                raise ValueError("Existing Alacrity policy. See MIGRATION.md")
            with Path("shedguard.toml").open("x", encoding="utf8") as f:
                f.write(checks.POLICY)
        elif args.command == "hooks":
            hooks(args.action)
        elif args.command == "sbom":
            print(json.dumps(engines.sbom(Path.cwd()), indent=2))
        elif getattr(args, "pushed", False):
            for line in sys.stdin:
                _, oid, _, _ = line.split()
                if not re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", oid):
                    raise ValueError("Invalid pre-push ref")
                if int(oid, 16):
                    with snapshot(False, oid) as root:
                        if scan(args, root):
                            return 1
        else:
            with snapshot(args.staged) as root:
                return scan(args, root)
        return 0
    except (EOFError, KeyboardInterrupt):
        print("Cancelled", file=sys.stderr)
        return 130
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        subprocess.SubprocessError,
        SyntaxError,
    ) as exc:
        print(f"shedguard: {exc}", file=sys.stderr)
        return 2
