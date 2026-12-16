from dataclasses import dataclass
from pathlib import Path
import re
import time
from typing import List, Optional, Sequence

from service.detection.incident import Incident
from service.diagnosis.code_locator import locate
from service.diagnosis.schema import Diagnosis
from service.resolution.patch_applier import PatchApplyError, StalePatchError, apply_function_patch
from service.resolution.patch_validator import (
    NEEDS_ATTENTION_PREFIX,
    ValidationConfig,
    validate_patch,
    validate_regression_test,
)
from service.resolution.sandbox import Sandbox
from service.resolution.schema import Check, TestSummary, VerificationReport
from service.scope import ignore_args, pytest_targets
from service.resolution.test_runner import RunnerUnavailable, TestRunner, get_test_runner


@dataclass(frozen=True)
class VerifierConfig:
    sandbox_mode: str = "auto"
    keep_sandbox: bool = False
    test_timeout: float = 120.0
    validation_config: Optional[ValidationConfig] = None
    # None -> TEST_PATHS / autodetected defaults (see service/scope.py). Excluded dirs are always ignored.
    test_targets: Optional[Sequence[str]] = None


_EXIT_CODE_MEANING = {
    2: "interrupted",
    3: "pytest internal error",
    4: "usage error, e.g. a TEST_PATHS entry does not exist",
    5: "no tests collected",
}


def run_problem(summary: TestSummary) -> Optional[str]:
    """Why a test run cannot count as evidence (crash, collection error, nothing executed), else None."""
    tail = f" Output: {summary.output_tail}" if summary.output_tail else ""
    if summary.crashed:
        code = summary.exit_code
        meaning = _EXIT_CODE_MEANING.get(code) if code is not None else None
        if code is not None and code < 0:
            meaning = f"killed by signal {-code}"
        return f"the pytest runner crashed (exit code {code}{'; ' + meaning if meaning else ''}).{tail}"
    if summary.collection_errors:
        return f"pytest reported {summary.collection_errors} collection error(s).{tail}"
    if summary.executed == 0:
        return f"pytest collected 0 tests.{tail}"
    return None


def _targets(cfg: VerifierConfig, sandbox_path: Path) -> list[str]:
    if cfg.test_targets is not None:
        return list(cfg.test_targets) + ignore_args(sandbox_path)
    return pytest_targets(sandbox_path)


def _write_regression_test(sandbox_path: Path, incident_id: str, source: str) -> Path:
    tests_dir = sandbox_path / "tests"
    reg_dir = tests_dir / "regression"
    reg_dir.mkdir(parents=True, exist_ok=True)
    if (tests_dir / "__init__.py").exists() and not (reg_dir / "__init__.py").exists():
        (reg_dir / "__init__.py").write_text("", encoding="utf-8")

    reg_file = reg_dir / f"test_heal_{incident_id[:8]}.py"
    reg_file.write_text(source, encoding="utf-8")
    return reg_file


_AGENT_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+agent\b", re.MULTILINE)


def _target_modules(sandbox_path: Path, target_file: str) -> list[str]:
    """Modules that must import in the runner environment: `agent` (if used) and the target app."""
    modules: list[str] = []
    uses_agent = False
    for i, py in enumerate(sandbox_path.rglob("*.py")):
        if i > 400:
            break
        try:
            if _AGENT_IMPORT_RE.search(py.read_text(encoding="utf-8", errors="ignore")):
                uses_agent = True
                break
        except OSError:
            continue
    if uses_agent:
        modules.append("agent")
    parts = [p for p in Path(target_file).with_suffix("").parts if p not in (".", "")]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if parts:
        modules.append(".".join(parts))
    return modules


def preflight_environment(
    sandbox_path: Path, target_file: str, test_runner: TestRunner
) -> Optional[str]:
    """Return an actionable error message if the runner environment cannot import the app, else None."""
    modules = _target_modules(sandbox_path, target_file)
    try:
        ok, detail = test_runner.check_imports(sandbox_path, modules)
    except Exception as exc:  # runner infrastructure problem
        return f"Preflight could not run in the {test_runner.isolation} runner: {type(exc).__name__}: {exc}"
    if ok:
        return None
    if "agent" in modules and re.search(r"No module named 'agent'", detail):
        return (
            "Preflight failed: the runner environment cannot import the 'agent' package "
            "(required by the target app). Run: pip install -e .  in the environment that runs the "
            f"service (and bake it into the runner image). Detail: {detail}"
        )
    return f"Preflight failed: target module(s) {', '.join(modules)} cannot be imported: {detail}"


def check_runner_environment(test_runner: Optional[TestRunner] = None) -> Optional[str]:
    """Return an actionable problem description (no secrets) if verification cannot work, else None.

    Used by the benchmark and service startup: the selected runner must exist and its Python
    environment must be able to import the `agent` package.
    """
    import tempfile

    try:
        runner = test_runner or get_test_runner()
    except (RunnerUnavailable, ValueError) as exc:
        return str(exc)
    with tempfile.TemporaryDirectory(prefix="env_preflight_") as tmp:
        try:
            ok, detail = runner.check_imports(tmp, ["agent"])
        except Exception as exc:
            return f"Preflight could not run in the {runner.isolation} runner: {type(exc).__name__}: {exc}"
    if ok:
        return None
    return (
        "The runner environment cannot import the 'agent' package. Run: pip install -e .  "
        f"(for RUNNER=docker, rebuild the runner image). Detail: {detail}"
    )


def verify(
    repo_path: Path | str,
    incident: Incident,
    diagnosis: Diagnosis,
    config: Optional[VerifierConfig] = None,
    runner: Optional[TestRunner] = None,
) -> VerificationReport:
    """Verify a Diagnosis patch in an isolated Sandbox; every report is stamped with its isolation level."""
    start = time.perf_counter()
    try:
        test_runner: TestRunner = runner or get_test_runner()
    except (RunnerUnavailable, ValueError) as exc:
        return VerificationReport(
            incident_id=incident.incident_id,
            diagnosis_id=diagnosis.diagnosis_id,
            status="error",
            checks=[Check(name="runner", ok=False, detail=str(exc))],
            duration_s=time.perf_counter() - start,
            warnings=[f"Verification refused: {exc}"],
        )
    report = _verify_impl(repo_path, incident, diagnosis, config, test_runner)
    report.isolation = test_runner.isolation  # type: ignore[assignment]
    confinement = getattr(test_runner, "confinement", None)
    if report.isolation == "process-only" and confinement:
        report.warnings.append(f"Process-only isolation: {confinement}.")
    return report


def _verify_impl(
    repo_path: Path | str,
    incident: Incident,
    diagnosis: Diagnosis,
    config: Optional[VerifierConfig],
    test_runner: TestRunner,
) -> VerificationReport:
    start = time.perf_counter()
    cfg = config or VerifierConfig()
    warnings: List[str] = []
    checks: List[Check] = []

    if diagnosis.proposed_patch is None:
        return VerificationReport(
            incident_id=incident.incident_id,
            diagnosis_id=diagnosis.diagnosis_id,
            status="rejected",
            checks=[Check(name="has_patch", ok=False, detail="no patch")],
            duration_s=time.perf_counter() - start,
            warnings=warnings,
        )

    try:
        code_ctx = locate(incident, repo_path)
        if code_ctx is None:
            return VerificationReport(
                incident_id=incident.incident_id,
                diagnosis_id=diagnosis.diagnosis_id,
                status="rejected",
                checks=[Check(name="locate", ok=False, detail="Could not locate target function.")],
                duration_s=time.perf_counter() - start,
                warnings=warnings,
            )

        with Sandbox(
            repo_path=repo_path,
            incident_id=incident.incident_id,
            mode=cfg.sandbox_mode,
            keep=cfg.keep_sandbox,
        ) as sandbox:
            assert sandbox.path is not None
            sandbox_path = sandbox.path
            branch_name = sandbox.branch_name
            warnings.extend(sandbox.warnings)

            # 3b. Preflight: the runner environment must be able to import the agent and the app.
            pf_error = preflight_environment(sandbox_path, code_ctx.file, test_runner)
            if pf_error is not None:
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="error",
                    checks=[Check(name="preflight", ok=False, detail=pf_error)],
                    duration_s=time.perf_counter() - start,
                    warnings=[pf_error],
                )
            # 4. Run full existing suite -> pre_tests.
            suite_targets = _targets(cfg, sandbox_path)
            pre_tests = test_runner.run(
                sandbox_path,
                targets=suite_targets,
                timeout=cfg.test_timeout,
            )
            if pre_tests.timed_out:
                warnings.append("Pre-patch test suite timed out.")
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="failed",
                    checks=checks,
                    pre_tests=pre_tests,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )
            baseline_problem = run_problem(pre_tests)
            if baseline_problem is not None:
                shown = " ".join(t for t in suite_targets if not t.startswith("--")) or "(pytest default discovery)"
                msg = (
                    f"Baseline test run is invalid: {baseline_problem} Nothing can be verified without "
                    f"at least one test that runs before the patch. Tested: {shown}. Point TARGET_APP_PATH "
                    "at your application's repository root and set TEST_PATHS to its test directories "
                    "(comma-separated, relative to TARGET_APP_PATH)."
                )
                warnings.append(msg)
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="error",
                    checks=checks + [Check(name="baseline_tests", ok=False, detail=msg)],
                    pre_tests=pre_tests,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )

            # 5. Optional generated regression test (must FAIL before the patch).
            regression_test_valid: Optional[bool] = None
            regression_red_to_green = False
            regression_test_source = diagnosis.regression_test
            reg_file: Optional[Path] = None

            if regression_test_source:
                reg_checks = validate_regression_test(regression_test_source)
                checks.extend(reg_checks)
                if all(c.ok for c in reg_checks):
                    reg_file = _write_regression_test(
                        sandbox_path, incident.incident_id, regression_test_source
                    )
                    reg_rel = str(reg_file.relative_to(sandbox_path))
                    reg_pre = test_runner.run(
                        sandbox_path, targets=[reg_rel], timeout=cfg.test_timeout
                    )
                    if reg_pre.timed_out:
                        warnings.append("Pre-patch regression test timed out.")
                        return VerificationReport(
                            incident_id=incident.incident_id,
                            diagnosis_id=diagnosis.diagnosis_id,
                            status="failed",
                            checks=checks,
                            pre_tests=pre_tests,
                            regression_test_valid=False,
                            regression_test_source=regression_test_source,
                            branch_name=branch_name,
                            duration_s=time.perf_counter() - start,
                            warnings=warnings,
                        )
                    if reg_pre.failed + reg_pre.errors > 0:
                        regression_test_valid = True
                    else:
                        regression_test_valid = False
                        warnings.append(
                            "Generated regression test passed before the patch; ignored as evidence."
                        )
                        reg_file.unlink(missing_ok=True)
                        reg_file = None
                else:
                    regression_test_valid = False
                    warnings.append("Generated regression test failed static validation.")

            # 6. Apply patch (with stale check) and run static validation.
            target_file_path = sandbox_path / code_ctx.file
            original_file_text = target_file_path.read_text(encoding="utf-8")
            try:
                new_file_text, diff = apply_function_patch(
                    sandbox_path=sandbox_path,
                    relative_file=code_ctx.file,
                    function_name=diagnosis.proposed_patch.function_name,
                    expected_original_source=code_ctx.function_source,
                    corrected_function=diagnosis.proposed_patch.corrected_function,
                )
            except StalePatchError as exc:
                warnings.append(str(exc))
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="stale",
                    checks=checks,
                    pre_tests=pre_tests,
                    regression_test_valid=regression_test_valid,
                    regression_test_source=regression_test_source,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )
            except PatchApplyError as exc:
                warnings.append(str(exc))
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="rejected",
                    checks=checks,
                    pre_tests=pre_tests,
                    regression_test_valid=regression_test_valid,
                    regression_test_source=regression_test_source,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )

            patch_checks = validate_patch(
                original_file_text,
                new_file_text,
                code_ctx.function_name,
                config=cfg.validation_config,
            )
            checks.extend(patch_checks)
            for c in patch_checks:
                if c.ok and c.detail.startswith("Warning:"):
                    warnings.append(c.detail)

            if not all(c.ok for c in patch_checks):
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="rejected",
                    checks=checks,
                    diff=diff,
                    pre_tests=pre_tests,
                    regression_test_valid=regression_test_valid,
                    regression_test_source=regression_test_source,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )

            # 7. Run regression test after patch (if valid pre-patch).
            if regression_test_valid and reg_file is not None:
                reg_rel = str(reg_file.relative_to(sandbox_path))
                reg_post = test_runner.run(
                    sandbox_path, targets=[reg_rel], timeout=cfg.test_timeout
                )
                if reg_post.timed_out:
                    warnings.append("Post-patch regression test timed out.")
                    return VerificationReport(
                        incident_id=incident.incident_id,
                        diagnosis_id=diagnosis.diagnosis_id,
                        status="failed",
                        checks=checks,
                        diff=diff,
                        pre_tests=pre_tests,
                        regression_test_valid=regression_test_valid,
                        regression_red_to_green=False,
                        regression_test_source=regression_test_source,
                        branch_name=branch_name,
                        duration_s=time.perf_counter() - start,
                        warnings=warnings,
                    )
                regression_red_to_green = (
                    reg_post.failed == 0 and reg_post.errors == 0 and reg_post.passed > 0
                )
                # Remove generated test before running full suite so pre/post test sets match
                # and diff remains strictly production code only.
                reg_file.unlink(missing_ok=True)

            # 8. Run full existing suite -> post_tests.
            post_tests = test_runner.run(
                sandbox_path,
                targets=suite_targets,
                timeout=cfg.test_timeout,
            )
            if post_tests.timed_out:
                warnings.append("Post-patch test suite timed out.")
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="failed",
                    checks=checks,
                    diff=diff,
                    pre_tests=pre_tests,
                    post_tests=post_tests,
                    regression_test_valid=regression_test_valid,
                    regression_red_to_green=regression_red_to_green,
                    regression_test_source=regression_test_source,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )

            post_problem = run_problem(post_tests)
            if post_problem is not None:
                msg = f"Post-patch test run is invalid: {post_problem}"
                warnings.append(msg)
                return VerificationReport(
                    incident_id=incident.incident_id,
                    diagnosis_id=diagnosis.diagnosis_id,
                    status="failed",
                    checks=checks + [Check(name="post_tests", ok=False, detail=msg)],
                    diff=diff,
                    pre_tests=pre_tests,
                    post_tests=post_tests,
                    regression_test_valid=regression_test_valid,
                    regression_red_to_green=regression_red_to_green,
                    regression_test_source=regression_test_source,
                    branch_name=branch_name,
                    duration_s=time.perf_counter() - start,
                    warnings=warnings,
                )

            pre_passed = set(pre_tests.passed_ids)
            pre_failed = set(pre_tests.failed_ids)
            post_passed = set(post_tests.passed_ids)

            new_failures = sorted(pre_passed - post_passed)
            fixed_existing_tests = sorted(pre_failed & post_passed)

            if new_failures or (regression_test_valid is True and not regression_red_to_green):
                status = "failed"
            elif pre_tests.executed < 1 or post_tests.executed < 1:
                status = "unverified"  # defensive: unreachable after the validity checks above
            elif regression_red_to_green or len(fixed_existing_tests) > 0:
                status = "verified"
            else:
                status = "unverified"
            attention = [
                c.detail for c in checks if c.name == "imports" and c.detail.startswith(NEEDS_ATTENTION_PREFIX)
            ]
            if attention and status == "verified":
                status = "unverified"
                warnings.append(f"Downgraded verified -> unverified for human attention. {attention[0]}")

            return VerificationReport(
                incident_id=incident.incident_id,
                diagnosis_id=diagnosis.diagnosis_id,
                status=status,
                checks=checks,
                diff=diff,
                pre_tests=pre_tests,
                post_tests=post_tests,
                regression_test_valid=regression_test_valid,
                regression_red_to_green=regression_red_to_green,
                regression_test_source=regression_test_source,
                fixed_existing_tests=fixed_existing_tests,
                new_failures=new_failures,
                branch_name=branch_name,
                duration_s=time.perf_counter() - start,
                warnings=warnings,
            )
    except Exception as exc:
        warnings.append(f"Infrastructure error: {type(exc).__name__}: {exc}")
        return VerificationReport(
            incident_id=incident.incident_id,
            diagnosis_id=diagnosis.diagnosis_id,
            status="error",
            checks=checks,
            duration_s=time.perf_counter() - start,
            warnings=warnings,
        )
