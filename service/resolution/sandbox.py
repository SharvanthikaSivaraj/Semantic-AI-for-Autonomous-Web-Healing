from pathlib import Path
import shutil
import tempfile
from typing import Optional

_COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    "venv",
    "seman313",
    "__pycache__",
    "*.db",
    "*.jsonl",
    ".env",
    "node_modules",
    "proposals",
)


class Sandbox:
    """Read-only-source workspace context manager using an isolated directory copy."""

    def __init__(
        self,
        repo_path: Path | str,
        incident_id: str,
        mode: str = "copy",
        keep: bool = False,
    ) -> None:
        self.repo_path = Path(repo_path).resolve()
        self.incident_id = incident_id
        self.mode = "copy"
        self.keep = keep

        self.path: Optional[Path] = None
        self.branch_name: Optional[str] = None
        self.warnings: list[str] = []
        self._base_dir: Optional[Path] = None

    def __enter__(self) -> "Sandbox":
        self._base_dir = Path(tempfile.mkdtemp(prefix=f"heal_{self.incident_id[:8]}_"))
        copy_path = self._base_dir / "repo"
        shutil.copytree(self.repo_path, copy_path, ignore=_COPY_IGNORE)
        self.path = copy_path
        self.branch_name = None
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self.keep:
            return
        if self._base_dir is not None and self._base_dir.exists():
            shutil.rmtree(self._base_dir, ignore_errors=True)
