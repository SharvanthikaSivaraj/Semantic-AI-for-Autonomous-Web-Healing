from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, Optional, Tuple, Union

from service.delivery.trace_format import display_path, format_trace_for_humans, sanitize_markdown, scrub_paths
from service.detection.incident import Incident
from service.diagnosis.schema import Diagnosis
from service.resolution.schema import VerificationReport

_VALID_ID_RE = re.compile(r"^[A-Za-z0-9-]+$")
_BACKTICK_RUN_RE = re.compile(r"`+")


@dataclass(frozen=True)
class ProposalBundle:
    incident_id: str
    proposal_dir: Path
    patch_path: Path
    report_path: Path
    meta_path: Path
    regression_test_path: Optional[Path]
    meta: Dict[str, Any]


def _validate_incident_id(incident_id: str) -> str:
    if not incident_id or not _VALID_ID_RE.match(incident_id):
        raise ValueError(f"Invalid incident_id for filesystem path: {incident_id!r}")
    return incident_id


def _code_fence(content: str) -> str:
    """A backtick fence longer than any backtick run in content, so content can never close it."""
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


def _extract_target_file_from_diff(diff: str) -> Optional[str]:
    for line in diff.splitlines():
        if line.startswith("--- a/"):
            return line[6:].strip()
    return None


def _sha256_file(path: Path) -> Optional[str]:
    try:
        if path.is_file():
            return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        pass
    return None


def _stack_trace_text(incident: Incident, project_root: Path, max_len: int = 3000) -> str:
    for ev in reversed(incident.evidence):
        if isinstance(ev, dict) and ev.get("stack_trace"):
            return format_trace_for_humans(ev["stack_trace"], project_root, max_chars=max_len)
    return "No stack trace captured."


class ProposalWriter:
    """Writes reviewable proposal bundles without ever modifying the target repository."""

    def __init__(
        self,
        proposals_dir: Optional[Union[str, Path]] = None,
        target_repo_path: Optional[Union[str, Path]] = None,
    ) -> None:
        raw_dir = proposals_dir if proposals_dir is not None else (os.getenv("PROPOSALS_DIR") or "proposals")
        raw_target = target_repo_path if target_repo_path is not None else (os.getenv("TARGET_APP_PATH") or ".")

        self.target_repo_path = Path(raw_target).resolve()
        self.proposals_dir = Path(raw_dir).resolve()

        # Refuse a proposals dir inside the target repo unless it is literally <repo>/proposals.
        if self.proposals_dir.is_relative_to(self.target_repo_path):
            if self.proposals_dir != (self.target_repo_path / "proposals"):
                raise ValueError(
                    f"Unsafe proposals_dir inside target repo: {self.proposals_dir}"
                )

    def write(
        self,
        incident: Incident,
        diagnosis: Diagnosis,
        verification: VerificationReport,
    ) -> ProposalBundle:
        inc_id = _validate_incident_id(incident.incident_id)
        short_id = inc_id[:8]

        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        bundle_dir = (self.proposals_dir / short_id).resolve()
        if not bundle_dir.is_relative_to(self.proposals_dir):
            raise ValueError("Bundle path escaped proposals_dir")
        bundle_dir.mkdir(parents=True, exist_ok=True)

        patch_path = bundle_dir / "fix.patch"
        patch_path.write_text(verification.diff or "", encoding="utf-8")

        reg_path: Optional[Path] = None
        if verification.regression_test_valid and verification.regression_test_source:
            reg_path = bundle_dir / "regression_test.py"
            header = f"# Intended location: tests/regression/test_heal_{short_id}.py\n\n"
            reg_path.write_text(header + verification.regression_test_source, encoding="utf-8")

        target_file = _extract_target_file_from_diff(verification.diff)
        base_sha = _sha256_file(self.target_repo_path / target_file) if target_file else None

        pre_summary = (
            f"{verification.pre_tests.passed} passed / {verification.pre_tests.failed} failed"
            if verification.pre_tests
            else "n/a"
        )
        post_summary = (
            f"{verification.post_tests.passed} passed / {verification.post_tests.failed} failed"
            if verification.post_tests
            else "n/a"
        )
        def _md(text: str, max_len: int = 2000) -> str:
            # Untrusted prose: absolute paths rewritten for display, then the sanitizing pipeline.
            return sanitize_markdown(scrub_paths(text, self.target_repo_path), max_len)

        bundle_shown = display_path(bundle_dir, self.target_repo_path)
        warnings_md = "\n".join(
            f"- {_md(w, 400)}" for w in (verification.warnings + diagnosis.warnings)
        ) or "- None"

        reg_copy_cmd = (
            f"\nmkdir -p tests/regression && cp {bundle_shown}/regression_test.py tests/regression/test_heal_{short_id}.py"
            if reg_path is not None
            else ""
        )

        isolation_note = (
            " — **process-only: patched code ran WITHOUT container isolation; review the diff carefully**"
            if verification.isolation == "process-only"
            else ""
        )

        stack_text = _stack_trace_text(incident, self.target_repo_path)
        stack_fence = _code_fence(stack_text)

        report_md = f"""# Healing Proposal `{short_id}`

> **Note:** This tool never modified your repository. It only generated this proposal bundle for human review.

## Summary
- **Incident ID:** `{inc_id}`
- **Route:** `{incident.route}`
- **Category:** `{incident.bug_category.value}` | **Severity:** `{incident.severity.value}`
- **Verification Status:** `{verification.status}`
- **Isolation:** `{verification.isolation or 'unknown'}`{isolation_note}
- **Provider / Model:** `{diagnosis.provider_used}` / `{diagnosis.model_name or 'n/a'}` (confidence: `{diagnosis.confidence:.2f}`)

## Root Cause
{_md(diagnosis.root_cause)}

## Reasoning
{_md(diagnosis.reasoning)}

## Verification Results
| Check | Result |
|---|---|
| Regression red → green | `{verification.regression_red_to_green}` |
| Existing tests fixed | `{', '.join(verification.fixed_existing_tests) or 'None'}` |
| Tests before patch | `{pre_summary}` |
| Tests after patch | `{post_summary}` |
| New failures | `{', '.join(verification.new_failures) or 'None'}` |

## Stack Trace (project frames, redacted)
<details>
<summary>Show stack trace</summary>

{stack_fence}text
{stack_text}
{stack_fence}

</details>

## Warnings
{warnings_md}

## How to Apply (from your repository root)
```zsh
git apply --check {bundle_shown}/fix.patch
git apply {bundle_shown}/fix.patch{reg_copy_cmd}
```

To undo:
```zsh
git apply -R {bundle_shown}/fix.patch
```
"""
        report_path = bundle_dir / "REPORT.md"
        report_path.write_text(report_md, encoding="utf-8")

        meta: Dict[str, Any] = {
            "incident_id": inc_id,
            "diagnosis_id": diagnosis.diagnosis_id,
            "status": verification.status,
            "isolation": verification.isolation,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "target_file": target_file,
            "base_file_sha256": base_sha,
        }
        meta_path = bundle_dir / "meta.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        return ProposalBundle(
            incident_id=inc_id,
            proposal_dir=bundle_dir,
            patch_path=patch_path,
            report_path=report_path,
            meta_path=meta_path,
            regression_test_path=reg_path,
            meta=meta,
        )


def check_applicable(bundle_or_dir: Union[ProposalBundle, Path, str], repo_path: Union[Path, str]) -> Tuple[bool, str]:
    """Check in a temp directory whether fix.patch still applies cleanly to repo_path without touching repo_path."""
    bundle_dir = bundle_or_dir.proposal_dir if isinstance(bundle_or_dir, ProposalBundle) else Path(bundle_or_dir)
    patch_path = bundle_dir / "fix.patch"
    meta_path = bundle_dir / "meta.json"
    if not patch_path.is_file():
        return False, "Missing fix.patch"

    patch_text = patch_path.read_text(encoding="utf-8")
    if not patch_text.strip():
        return False, "Empty patch"

    target_file: Optional[str] = None
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            target_file = meta.get("target_file")
        except Exception:
            pass
    if not target_file:
        target_file = _extract_target_file_from_diff(patch_text)
    if not target_file:
        return False, "Could not determine target file from patch"

    src_root = Path(repo_path).resolve()
    src_file = (src_root / target_file).resolve()
    if not src_file.is_relative_to(src_root) or not src_file.is_file():
        return False, f"Target file not found: {target_file}"

    with tempfile.TemporaryDirectory(prefix="check_apply_") as tmp_str:
        tmp_root = Path(tmp_str)
        dest_file = tmp_root / target_file
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dest_file)

        proc = subprocess.run(
            ["git", "apply", "--check", str(patch_path.resolve())],
            cwd=str(tmp_root),
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return True, "Applies cleanly"
        err = (proc.stderr or proc.stdout or "git apply --check failed").strip()
        return False, f"Repo has changed since proposal was generated: {err}"
