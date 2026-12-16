"""Which parts of the target repository the verifier tests and the startup static scan reads.

TEST_PATHS   comma-separated test directories/files, relative to TARGET_APP_PATH.
             Default: whichever of `tests` and `demo_app/tests` exist.
SCAN_EXCLUDE comma-separated directories (relative to TARGET_APP_PATH) to skip in addition to the
             always-excluded `benchmark`, `audit`, `docs` and `proposals`. Applies to both the startup
             static scan and pytest collection.
"""
import os
from pathlib import Path
from typing import Iterable, List, Sequence

DEFAULT_TEST_PATHS = ("tests", "demo_app/tests")
ALWAYS_EXCLUDED = ("benchmark", "audit", "docs", "proposals")


def _split(raw: str) -> List[str]:
    return [p.strip().strip("/") for p in raw.split(",") if p.strip().strip("/")]


def excluded_dirs() -> List[str]:
    return list(dict.fromkeys([*ALWAYS_EXCLUDED, *_split(os.getenv("SCAN_EXCLUDE", ""))]))


def is_excluded(rel_parts: Sequence[str], excluded: Iterable[str]) -> bool:
    """True if a path (given as parts relative to the scanned root) lies under an excluded directory."""
    for ex in excluded:
        ex_parts = Path(ex).parts
        if tuple(rel_parts[: len(ex_parts)]) == ex_parts:
            return True
    return False


def test_paths(root: Path | str) -> List[str]:
    """Configured TEST_PATHS as given (a typo then surfaces as an invalid run), else the defaults that exist."""
    configured = _split(os.getenv("TEST_PATHS", ""))
    if configured:
        return configured
    return [p for p in DEFAULT_TEST_PATHS if (Path(root) / p).is_dir()]


def ignore_args(root: Path | str) -> List[str]:
    return [f"--ignore={d}" for d in excluded_dirs() if (Path(root) / d).exists()]


def pytest_targets(root: Path | str) -> List[str]:
    """pytest positional targets plus --ignore options for the excluded directories."""
    return test_paths(root) + ignore_args(root)
