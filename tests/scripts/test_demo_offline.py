"""scripts/demo_offline.py: the no-API-key path in the README must keep working."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

from service.delivery.proposals import check_applicable

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for sub in ("demo_app", "agent", "service"):
        for p in sorted((root / sub).rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".db":
                h.update(str(p.relative_to(root)).encode() + p.read_bytes())
    return h.hexdigest()


@pytest.mark.slow
def test_offline_demo_produces_verified_proposals_without_touching_the_repo(tmp_path):
    before = _tree_hash(REPO_ROOT)
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_TOKEN"))}
    env.pop("ALLOW_UNSAFE_SUBPROCESS_RUNNER", None)
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "demo_offline.py"), "--allow-process-only", "--out", str(tmp_path)],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "NOT a model-quality result" in proc.stdout
    bundles = sorted(p for p in (tmp_path / "proposals").iterdir() if (p / "fix.patch").exists())
    assert len(bundles) == 5, proc.stdout
    for b in bundles:
        assert check_applicable(b, REPO_ROOT)[0], b
        assert "golden hand-written fix" in (b / "REPORT.md").read_text()
    assert _tree_hash(REPO_ROOT) == before


def test_offline_demo_refuses_without_a_runner(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_TOKEN"))}
    env.pop("ALLOW_UNSAFE_SUBPROCESS_RUNNER", None)
    env["RUNNER"] = "subprocess"  # no Docker involvement; without the opt-in this must refuse
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "demo_offline.py"), "--out", str(tmp_path)],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 2
    assert "--allow-process-only" in proc.stderr
