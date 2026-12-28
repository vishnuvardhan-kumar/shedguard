"""Static checks. Never import or execute the application under review."""

import ast
import hashlib
import re
from dataclasses import asdict, dataclass
from datetime import date

try:
    import tomllib
except ImportError:
    import tomli as tomllib

POLICY = """[security]
profile = "production"
fail_on = "high"
bandit = true
gitleaks = true
pip_audit = true
require_lock = true
require_non_root = true
"""
LEVELS = ["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    message: str
    severity: str = "high"
    evidence: str = ""

    @property
    def key(self):
        return hashlib.sha256(
            "\0".join(
                [self.rule, self.path, self.severity, self.message, self.evidence]
            ).encode()
        ).hexdigest()

    def public(self):
        item = asdict(self)
        del item["evidence"]
        return dict(item, fingerprint=self.key)


def policy(root):
    if (root / "alacrity.toml").exists() or (root / ".alacrity-baseline.json").exists():
        raise ValueError(
            "Migrate legacy policy and baseline filenames first. See MIGRATION.md"
        )
    cfg = tomllib.loads((root / "shedguard.toml").read_text(encoding="utf8"))
    defaults = tomllib.loads(POLICY)["security"]
    settings = cfg["security"]
    if set(cfg) - {"security", "exception"} or set(settings) != set(defaults):
        raise ValueError("Unknown or missing policy fields")
    if settings["profile"] != "production" or settings["fail_on"] not in LEVELS:
        raise ValueError("Invalid profile or severity")
    for k, v in defaults.items():
        if type(v) is not type(settings[k]):
            raise ValueError(f"Incorrect policy type for {k}")
    exceptions = set()
    for ex in cfg.get("exception", []):
        if (
            not re.fullmatch("[a-f0-9]{64}", ex["fingerprint"])
            or not ex["reason"].strip()
        ):
            raise ValueError("Exceptions require a fingerprint and reason")
        if date.fromisoformat(ex["expires"]) < date.today():
            raise ValueError("Expired exception: " + ex["fingerprint"])
        exceptions.add(ex["fingerprint"])
    return settings, exceptions


def python_checks(path, text):
    tree = ast.parse(text, filename=path)
    for n in ast.walk(tree):
        pairs = []
        if isinstance(n, ast.Assign):
            pairs = [(t.id, n.value) for t in n.targets if isinstance(t, ast.Name)]
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            pairs = [(n.target.id, n.value)]
        elif isinstance(n, ast.Call):
            pairs = [(k.arg, k.value) for k in n.keywords]
        for name, value in pairs:

            def issue(rule, message, n=n):
                return Finding(rule, path, n.lineno, message, evidence=ast.dump(n))

            if (
                name in {"DEBUG", "debug"}
                and isinstance(value, ast.Constant)
                and value.value
            ):
                yield issue("PY001", "Disable production debug mode")
            if (
                name in {"verify", "SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"}
                and isinstance(value, ast.Constant)
                and value.value is False
            ):
                yield issue("PY002", f"Enable {name}")
            if (
                name in {"ALLOWED_HOSTS", "allow_origins"}
                and isinstance(value, (ast.List, ast.Tuple))
                and any(
                    isinstance(x, ast.Constant) and x.value == "*" for x in value.elts
                )
            ):
                yield issue("PY003", "Replace wildcard with explicit hosts or origins")
            if (
                name
                and name.upper()
                in {"SECRET_KEY", "PASSWORD", "API_KEY", "ACCESS_TOKEN"}
                and isinstance(value, ast.Constant)
                and isinstance(value.value, str)
                and value.value
            ):
                yield issue("PY004", "Read secret from a runtime secret provider")


def docker_checks(path, text):
    user = ""
    for i, line in enumerate(text.splitlines(), 1):
        fields = line.strip().split()
        if not fields:
            continue
        if fields[0].upper() == "FROM":
            user = ""
            if "@sha256:" not in line and fields[-1] != "scratch":
                yield Finding(
                    "CTR002", path, i, "Pin base image by digest", "medium", line
                )
        if fields[0].upper() == "USER" and len(fields) > 1:
            user = fields[1].split(":")[0]
    if not re.fullmatch(r"[a-zA-Z_][\w.-]*|[1-9][0-9]*", user) or user == "root":
        yield Finding("CTR001", path, 1, "Set an explicit non-root USER in final stage")


def lock_entries(root):
    lock = root / "requirements.lock"
    if not lock.is_file():
        return []
    lines = lock.read_text(encoding="utf8").replace(chr(92) + "\n", " ").splitlines()
    packages = [
        s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#")
    ]
    if not all(
        re.fullmatch(r"[\w.-]+==[\w.+!-]+(?:\s+--hash=sha256:[a-fA-F0-9]{64})+", s)
        for s in packages
    ):
        return []
    return [s.split() for s in packages]


def local(root, settings, target=None):
    docker = target == "docker" or (not target and settings["require_non_root"])
    dependencies = target == "dependencies" or (not target and settings["require_lock"])
    for f in sorted(root.rglob("*")) if target != "dependencies" else ():
        if not f.is_file():
            continue
        path = f.relative_to(root).as_posix()
        if not target and f.suffix == ".py":
            yield from python_checks(path, f.read_bytes())
        if f.name.startswith("Dockerfile") and docker:
            yield from docker_checks(path, f.read_text(encoding="utf8"))
        if not target and f.name in {".env", "id_rsa", "id_ed25519"}:
            yield Finding(
                "SEC001", path, 1, "Remove sensitive file from source control"
            )
    if docker and not (root / "Dockerfile").is_file():
        yield Finding("CTR003", "Dockerfile", 1, "Missing production Dockerfile")
    if dependencies and not lock_entries(root):
        yield Finding(
            "DEP001",
            "requirements.lock",
            1,
            "Require exact versions and SHA-256 hashes",
        )
