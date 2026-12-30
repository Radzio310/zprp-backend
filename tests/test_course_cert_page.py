"""Testy JS edytora certyfikatów (odmiana nazwisk, pola, układy) uruchamiane z pytest."""
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


@pytest.mark.skipif(shutil.which("node") is None, reason="Wymaga Node.js")
@pytest.mark.parametrize("name", ["course_cert_odmiana.test.mjs", "course_cert_scena.test.mjs", "course_cert_ulepsz.test.mjs"])
def test_js(name):
    run = subprocess.run(["node", "--test", str(HERE / name)], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-1000:]
