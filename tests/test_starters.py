"""Run generated applications as separate processes, just as an operator would."""

import os
import subprocess
import sys

import pytest

from shedguard.scaffold import generate


@pytest.mark.parametrize(
    "name, module, args, expected",
    [
        ("cli", "typer", ["service.py", "example"], "example"),
        ("worker", "pydantic", ["service.py"], "job_id"),
        (
            "django",
            "django",
            [
                "-c",
                "import service; from django.test import Client; print(Client().get('/healthz',secure=True).status_code)",
            ],
            "200",
        ),
        (
            "fastapi",
            "fastapi",
            [
                "-c",
                "import service; from fastapi.testclient import TestClient; c=TestClient(service.app); print(c.get('/healthz').status_code,c.get('/docs').status_code)",
            ],
            "200 404",
        ),
    ],
)
def test_runtime(tmp_path, monkeypatch, name, module, args, expected):
    pytest.importorskip(module)
    monkeypatch.chdir(tmp_path)
    generate("starter", name, False)
    result = subprocess.run(
        [sys.executable, *args],
        cwd="starter",
        text=True,
        capture_output=True,
        env=dict(
            os.environ,
            DJANGO_SECRET_KEY="ephemeral-test-only",
            SERVICE_HOST="testserver",
        ),
        input='{"job_id":"batch-1"}\n',
        timeout=30,
        check=True,
    )
    assert expected in result.stdout
