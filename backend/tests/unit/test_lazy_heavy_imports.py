"""Importing the app must not pull in sklearn/scipy (about 100 MB and 3 s)."""
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def test_app_main_import_does_not_load_sklearn_or_scipy():
    code = (
        "import sys, app.main; "
        "bad = [m for m in ('sklearn', 'scipy') if m in sys.modules]; "
        "print('LOADED:' + ','.join(bad)); sys.exit(1 if bad else 0)"
    )
    r = subprocess.run([sys.executable, "-c", code], cwd=BACKEND,
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout[-500:] + r.stderr[-500:]
