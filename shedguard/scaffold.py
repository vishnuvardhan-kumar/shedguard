"""Production starters. The generated lock must be resolved on the target platform."""

import os
import re
import tempfile
from pathlib import Path

from .checks import POLICY
from .version import __version__

APPS = {
    "fastapi": (
        """from fastapi import FastAPI

app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/healthz")
def health():
    return {"status": "ok"}
""",
        "fastapi<1\nuvicorn<1",
        "uvicorn",
        "service:app",
        "--host",
        "0.0.0.0",
        "--no-server-header",
    ),
    "django": (
        """import os

from django.conf import settings
from django.core.wsgi import get_wsgi_application
from django.http import JsonResponse
from django.urls import path

settings.configure(
    DEBUG=False,
    SECRET_KEY=os.environ["DJANGO_SECRET_KEY"],
    ALLOWED_HOSTS=[os.environ["SERVICE_HOST"]],
    ROOT_URLCONF=__name__,
    MIDDLEWARE=["django.middleware.security.SecurityMiddleware",
                "django.middleware.csrf.CsrfViewMiddleware",
                "django.middleware.clickjacking.XFrameOptionsMiddleware"],
    SECURE_SSL_REDIRECT=True,
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    SECURE_CONTENT_TYPE_NOSNIFF=True,
)
urlpatterns = [path("healthz", lambda request: JsonResponse({"status": "ok"}))]
application = get_wsgi_application()
""",
        "django>=5.2,<6\ngunicorn>=23",
        "gunicorn",
        "--bind",
        "0.0.0.0:8000",
        "service:application",
    ),
    "cli": (
        """import typer

def main(name: str):
    typer.echo(name)

if __name__ == "__main__":
    typer.run(main)
""",
        "typer<1",
        "python",
        "-B",
        "service.py",
    ),
    "worker": (
        """import sys
from pydantic import BaseModel, ConfigDict, Field

class Job(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")

if __name__ == "__main__":
    for line in sys.stdin.buffer:
        print(Job.model_validate_json(line).model_dump_json(), flush=True)
""",
        "pydantic>=2,<3",
        "python",
        "-B",
        "service.py",
    ),
}
DOCKER = """FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.lock .
RUN python -m pip install --require-hashes --no-deps --only-binary=:all: --no-cache-dir -r requirements.lock && python -m pip check
COPY service.py .
USER 10001:10001
ENTRYPOINT """
WORKFLOW = """name: Security
on:
  pull_request:
  push:
  schedule:
    - cron: '15 6 * * 1'
permissions:
  contents: read
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Install approved verifier
        env:
          WHEEL: ${{ vars.POLICY_WHEEL_URL }}
          SHA: ${{ vars.POLICY_WHEEL_SHA256 }}
        run: |
          set -eu
          test -n "$WHEEL" && test -n "$SHA" || exit 2
          wheel="$RUNNER_TEMP/shedguard-{version}-py3-none-any.whl"
          curl -fsSL --proto '=https' "$WHEEL" -o "$wheel"
          echo "$SHA  $wheel" | sha256sum -c -
          python -m pip install "$wheel" bandit pip-audit
          go install github.com/zricethezav/gitleaks/v8@v8.24.2
          echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"
      - run: shedguard verify --format sarif > "$RUNNER_TEMP/security.sarif"
      - if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security
          path: ${{ runner.temp }}/security.sarif
"""


def generate(name, template, dry):
    import json

    if (
        not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name)
        or Path(name).is_reserved()
    ):
        raise ValueError("Use a simple project name")
    if os.path.lexists(name):
        raise FileExistsError(name)
    code, deps, *command = APPS[template]
    runtime = {
        "fastapi": "Terminate TLS at a trusted ingress. Probe GET /healthz.",
        "django": "Set SERVICE_HOST and DJANGO_SECRET_KEY. Supply a secure WSGI request scheme.",
        "worker": 'Send one JSON job per line on stdin, for example {"job_id":"batch-1"}.',
        "cli": "Pass a name as the first command argument.",
    }
    files = {
        "service.py": code,
        "requirements.in": deps + "\n",
        "shedguard.toml": POLICY,
        "Dockerfile": DOCKER + json.dumps(command) + "\n",
        ".dockerignore": "*\n!service.py\n!requirements.lock\n",
        ".gitignore": ".env*\n.venv/\n__pycache__/\n*.pyc\n",
        ".github/workflows/security.yml": WORKFLOW.replace("{version}", __version__),
        "README.md": f"""# {name}

Generate a platform-specific hash lock in Linux with Python 3.12 and uv.

    uv pip compile requirements.in --generate-hashes --no-annotate --no-header -o requirements.lock
    shedguard verify
    docker build -t {name.lower()} .

{runtime[template]}
Pin the base image digest before release.
Keep credentials outside the build context. Review shedguard.toml and the workflow.
Configure POLICY_WHEEL_URL and POLICY_WHEEL_SHA256 with your approved verifier build.
""",
    }
    if dry:
        print("\n".join(sorted(files)))
        return
    write_project(name, files)


def write_project(name, files):
    with tempfile.TemporaryDirectory(dir=".") as tmp:
        staging = Path(tmp) / name
        for path, text in files.items():
            dest = staging / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf8")
        if os.path.lexists(name):
            raise FileExistsError(name)
        staging.rename(name)
