"""Test runners for executing pytest inside a sandbox.

NOTE ON ISOLATION:
DockerRunner (`isolation = "container"`) is the default and the only runner that
confines patched code (`--network none`, read-only root, dropped capabilities, non-root user; only
the throwaway sandbox copy at /work and a tmpfs /tmp are writable).
SubprocessRunner (`isolation = "process-only"`) provides process-level isolation only
(scrubbed environment variables, hard wall-clock timeout with process-group kill, POSIX
resource limits, the sandbox copy's code files made read-only for the run and, on macOS where
`sandbox-exec` works, writes confined to the sandbox copy and a private temp dir). It is NOT
a security boundary against deliberately hostile code and is refused unless
ALLOW_UNSAFE_SUBPROCESS_RUNNER=1 is set.
"""

from abc import ABC, abstractmethod
from contextlib import contextmanager
import logging
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Dict, Iterator, List, Optional, Sequence
import uuid
import xml.etree.ElementTree as ET

from service.resolution.schema import TestSummary

logger = logging.getLogger(__name__)

UNSAFE_OPT_IN_ENV = "ALLOW_UNSAFE_SUBPROCESS_RUNNER"


class RunnerUnavailable(RuntimeError):
    """Raised when no acceptable isolation level is available for running patched code."""


def docker_usable() -> bool:
    """True when the docker CLI exists and the daemon answers."""
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def unsafe_runner_allowed() -> bool:
    return os.getenv(UNSAFE_OPT_IN_ENV, "0").strip() == "1"

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None  # type: ignore[assignment]


class TestRunner(ABC):
    """Abstract interface for running tests in a sandbox directory."""

    #: "container" or "process-only"; stamped onto every VerificationReport.
    isolation: str = "process-only"

    def check_imports(self, path: Path | str, modules: Sequence[str]) -> tuple[bool, str]:
        """Check, inside this runner's environment, that `modules` import cleanly."""
        raise NotImplementedError

    @abstractmethod
    def run(
        self,
        path: Path | str,
        targets: Optional[Sequence[str]] = None,
        timeout: float = 120.0,
    ) -> TestSummary:
        """Run pytest inside `path` and return a structured TestSummary."""


_IMPORT_CHECK_CODE = (
    "import importlib, sys\n"
    "for m in sys.argv[1:]:\n"
    "    importlib.import_module(m)\n"
)


def _import_check_result(returncode: int, stderr: str) -> tuple[bool, str]:
    if returncode == 0:
        return True, "ok"
    tail = (stderr or "").strip().splitlines()[-3:]
    return False, " | ".join(tail)[:600] or f"exit code {returncode}"


_NOBODY = "65534"


def _container_user() -> str:
    """Run as the host user's own non-root uid:gid, so the container can write the throwaway sandbox
    copy and the results dir (both owned by that user) and nothing else; root inside is never used.
    If the service itself runs as root, fall back to nobody (see _open_for_nobody)."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    gid = os.getgid() if hasattr(os, "getgid") else 0
    return f"{_NOBODY}:{_NOBODY}" if uid == 0 else f"{uid}:{gid}"


def _open_for_nobody(*dirs: Path) -> None:
    """Only when the host user is root: let `nobody` write the throwaway copy and results dir."""
    if _container_user() != f"{_NOBODY}:{_NOBODY}":
        return
    for d in dirs:
        for dirpath, dirnames, filenames in os.walk(d):
            for name in [dirpath, *(os.path.join(dirpath, n) for n in dirnames + filenames)]:
                try:
                    os.chmod(name, os.stat(name).st_mode | 0o777 if os.path.isdir(name) else os.stat(name).st_mode | 0o666)
                except OSError:
                    pass


def _remove_container(name: str, attempts: int = 5) -> None:
    """Force-remove a container (running or still being created) and wait until it is gone."""
    for _ in range(attempts):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False, timeout=30)
        listed = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"name=^{name}$"], capture_output=True, text=True, check=False, timeout=30
        )
        if listed.returncode != 0 or not listed.stdout.strip():
            return
        time.sleep(1.0)


class DockerRunner(TestRunner):
    """Hardened container-isolated runner (docker run --network none ...).

    The sandbox is a throwaway COPY of the target, so it is mounted read-write at /work (apps under
    test may create files next to their code, e.g. a SQLite database). Everything else stays locked
    down: no network, read-only root filesystem, /tmp as a noexec tmpfs, all capabilities dropped,
    no-new-privileges, pids/memory/cpu limits, a non-root user, no Docker socket and no host
    environment variables (only the four -e values below).
    """

    isolation = "container"

    def __init__(self, image: Optional[str] = None) -> None:
        self.image = image or os.getenv("RUNNER_IMAGE") or "web-healing-runner:latest"

    def _base_command(
        self,
        sandbox_path: Path,
        results_dir: Path,
        container_name: str,
    ) -> List[str]:
        cmd: List[str] = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=256m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "256",
            "--memory",
            "1g",
            "--cpus",
            "1",
            "--user",
            _container_user(),
            "-v",
            f"{sandbox_path}:/work:rw",
            "-v",
            f"{results_dir}:/results:rw",
            "-w",
            "/work",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "HOME=/tmp",
            "-e",
            "TMPDIR=/tmp",
            "-e",
            "PYTHONPATH=/work",
            self.image,
        ]
        return cmd

    def build_command(
        self,
        sandbox_path: Path,
        results_dir: Path,
        container_name: str,
        targets: Optional[Sequence[str]] = None,
    ) -> List[str]:
        cmd = self._base_command(sandbox_path, results_dir, container_name) + [
            "python",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--junitxml=/results/report.xml",
            "-q",
        ]
        if targets:
            cmd.extend(targets)
        return cmd

    def check_imports(self, path: Path | str, modules: Sequence[str]) -> tuple[bool, str]:
        if shutil.which("docker") is None:
            raise RuntimeError("'docker' CLI is not available on PATH.")
        with tempfile.TemporaryDirectory(prefix="docker_results_") as res_str:
            name = f"heal-check-{uuid.uuid4().hex[:12]}"
            _open_for_nobody(Path(path).resolve(), Path(res_str))
            cmd = self._base_command(Path(path).resolve(), Path(res_str), name)
            cmd += ["python", "-c", _IMPORT_CHECK_CODE, *modules]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
            except subprocess.TimeoutExpired:
                _remove_container(name)
                return False, "import check timed out inside the runner container"
            return _import_check_result(proc.returncode, proc.stderr)

    def run(
        self,
        path: Path | str,
        targets: Optional[Sequence[str]] = None,
        timeout: float = 120.0,
    ) -> TestSummary:
        if shutil.which("docker") is None:
            raise RuntimeError(
                "RUNNER=docker requested, but 'docker' CLI is not available on PATH."
            )

        sandbox_path = Path(path).resolve()
        start = time.perf_counter()
        container_name = f"heal-runner-{uuid.uuid4().hex[:12]}"

        with tempfile.TemporaryDirectory(prefix="docker_results_") as res_str:
            results_dir = Path(res_str)
            xml_path = results_dir / "report.xml"
            _open_for_nobody(sandbox_path, results_dir)
            cmd = self.build_command(sandbox_path, results_dir, container_name, targets=targets)

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                # rm -f works whether the container is running or still being created; then make sure
                # the CLI process is gone too (bounded wait: a stuck CLI must not hang the service).
                _remove_container(container_name)
                proc.kill()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    logger.warning("docker CLI did not exit after removing container %s", container_name)
                return TestSummary(
                    errors=1,
                    duration_s=time.perf_counter() - start,
                    timed_out=True,
                )

            duration_s = time.perf_counter() - start
            return _parse_junit_xml(xml_path, duration_s, proc.returncode, _output_tail(out, err))


def get_test_runner() -> TestRunner:
    """Select the runner. Docker is the default; process-only needs an explicit opt-in.

    RUNNER=auto (default): docker if usable, else SubprocessRunner only when
    ALLOW_UNSAFE_SUBPROCESS_RUNNER=1, else RunnerUnavailable.
    RUNNER=docker: docker or RunnerUnavailable. RUNNER=subprocess: requires the opt-in.
    """
    mode = os.getenv("RUNNER", "auto").strip().lower()
    if mode not in ("auto", "docker", "subprocess"):
        raise ValueError(f"Unsupported RUNNER mode: {mode!r}")
    if mode in ("auto", "docker"):
        if docker_usable():
            return DockerRunner()
        if mode == "docker":
            raise RunnerUnavailable("RUNNER=docker requested, but docker is not usable on this host.")
    if not unsafe_runner_allowed():
        raise RunnerUnavailable(
            "No container runtime is available and process-only verification is disabled. "
            "Install/start Docker, or set ALLOW_UNSAFE_SUBPROCESS_RUNNER=1 to accept that patched "
            "code runs WITHOUT isolation (isolation='process-only')."
        )
    logger.warning(
        "!!! %s=1: running LLM-patched code in a PROCESS-ONLY sandbox. This is NOT a security "
        "boundary; patched code has full host filesystem access. Use Docker for untrusted input. !!!",
        UNSAFE_OPT_IN_ENV,
    )
    return SubprocessRunner()


def _make_preexec(cpu_limit_s: int):
    def _apply_limits() -> None:
        if resource is None:
            return
        limits = [
            (resource.RLIMIT_CPU, (cpu_limit_s, cpu_limit_s)),
            (resource.RLIMIT_FSIZE, (100 * 1024 * 1024, 100 * 1024 * 1024)),
        ]
        if hasattr(resource, "RLIMIT_AS"):
            limits.append((resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024)))
        for res_id, pair in limits:
            try:
                resource.setrlimit(res_id, pair)
            except (ValueError, OSError):
                pass

    return _apply_limits


# pytest exit codes: 0 all passed, 1 some failed, 2 interrupted (e.g. collection errors), 3 internal
# error, 4 usage error, 5 no tests collected. Anything else (or a negative signal code) is a crash.
_NORMAL_EXIT_CODES = {0, 1, 2, 5}


def _output_tail(*streams: Optional[bytes], max_lines: int = 8, max_chars: int = 800) -> str:
    text = "\n".join((s or b"").decode("utf-8", errors="replace") for s in streams)
    lines = [ln for ln in text.strip().splitlines() if ln.strip()][-max_lines:]
    return "\n".join(lines)[-max_chars:]


def _parse_junit_xml(
    xml_path: Path, duration_s: float, returncode: int, output_tail: str = ""
) -> TestSummary:
    def _crash() -> TestSummary:
        return TestSummary(
            errors=1 if returncode != 0 else 0,
            duration_s=duration_s,
            timed_out=False,
            crashed=True,
            exit_code=returncode,
            output_tail=output_tail,
        )

    if not xml_path.exists():
        return _crash()
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return _crash()

    passed_ids: List[str] = []
    failed_ids: List[str] = []
    failed = 0
    errors = 0
    collection_errors = 0

    for tc in tree.getroot().iter("testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        test_id = f"{classname}::{name}" if classname else name

        error = tc.find("error")
        if tc.find("failure") is not None:
            failed += 1
            failed_ids.append(test_id)
        elif error is not None:
            errors += 1
            failed_ids.append(test_id)
            if error.attrib.get("message", "") == "collection failure":
                collection_errors += 1
        elif tc.find("skipped") is not None:
            continue
        else:
            passed_ids.append(test_id)

    crashed = returncode not in _NORMAL_EXIT_CODES or (returncode == 2 and collection_errors == 0)
    return TestSummary(
        passed=len(passed_ids),
        failed=failed,
        errors=errors,
        failed_ids=failed_ids,
        passed_ids=passed_ids,
        duration_s=duration_s,
        timed_out=False,
        collection_errors=collection_errors,
        crashed=crashed,
        exit_code=returncode,
        output_tail=output_tail,
    )


# Code and test configuration: what a patch would tamper with to fake a passing run.
_PROTECTED_SUFFIXES = (".py", ".pyi", ".pth", ".cfg", ".ini", ".toml")


@contextmanager
def _read_only_files(root: Path) -> Iterator[None]:
    """Strip write permission from code and test-config files under root for the duration of a run.

    Data files (e.g. the app's SQLite database from an earlier run) and directories stay writable so
    the app under test still works, the way Docker's tmpfs/volumes allow. Modes are restored afterwards.
    """
    saved: List[tuple[str, int]] = []
    try:
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                if not name.endswith(_PROTECTED_SUFFIXES):
                    continue
                fp = os.path.join(dirpath, name)
                try:
                    st = os.lstat(fp)
                    if stat.S_ISREG(st.st_mode):
                        os.chmod(fp, st.st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
                        saved.append((fp, st.st_mode))
                except OSError:
                    continue
        yield
    finally:
        for fp, mode in saved:
            try:
                os.chmod(fp, stat.S_IMODE(mode))
            except OSError:
                pass


_WRITE_JAIL_ENV = "PROCESS_ONLY_WRITE_JAIL"
_write_jail_probe: Optional[bool] = None


def write_jail_available() -> bool:
    """True when macOS `sandbox-exec` can confine file writes here (probed once; it fails when nested)."""
    global _write_jail_probe
    if os.getenv(_WRITE_JAIL_ENV, "auto").strip().lower() in ("0", "off", "false"):
        return False
    if _write_jail_probe is None:
        exe = shutil.which("sandbox-exec") if sys.platform == "darwin" else None
        ok = False
        if exe:
            try:
                ok = subprocess.run(
                    [exe, "-p", "(version 1)(allow default)(deny file-write* (subpath \"/private/var/empty\"))",
                     "/usr/bin/true"],
                    capture_output=True, timeout=10, check=False,
                ).returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
        _write_jail_probe = ok
    return _write_jail_probe


def _write_jail_prefix(writable: Sequence[Path]) -> List[str]:
    """sandbox-exec prefix denying file writes everywhere except `writable` and a few devices."""
    allowed = " ".join(f'(subpath "{os.path.realpath(p)}")' for p in writable)
    profile = (
        "(version 1)(allow default)(deny file-write*)"
        f'(allow file-write* {allowed} (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty")'
        ' (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))'
    )
    return ["sandbox-exec", "-p", profile]


class SubprocessRunner(TestRunner):
    """Runs pytest in a subprocess with scrubbed env, timeout, and POSIX limits.

    isolation == "process-only": NOT a security boundary. Where feasible the run is also restricted:
    the sandbox copy's code and test-config files are read-only and (macOS sandbox-exec) writes
    outside the sandbox copy and the run's temp dir are denied. See `confinement` for what applied.
    """

    isolation = "process-only"

    @property
    def confinement(self) -> str:
        if write_jail_available():
            return "writes confined to the sandbox copy and a private temp dir (macOS sandbox-exec)"
        return "sandbox code files read-only only; writes elsewhere on the host are NOT blocked"

    def check_imports(self, path: Path | str, modules: Sequence[str]) -> tuple[bool, str]:
        sandbox_path = Path(path).resolve()
        with tempfile.TemporaryDirectory(prefix="import_check_") as tmp_str:
            env = self._build_env(sandbox_path, Path(tmp_str))
            try:
                proc = subprocess.run(
                    [sys.executable, "-c", _IMPORT_CHECK_CODE, *modules],
                    cwd=str(sandbox_path),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    shell=False,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return False, "import check timed out"
        return _import_check_result(proc.returncode, proc.stderr)

    def _build_env(self, sandbox_path: Path, temp_dir: Path) -> Dict[str, str]:
        home_dir = temp_dir / "home"
        tmp_dir = temp_dir / "tmp"
        home_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)

        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "TMPDIR": str(tmp_dir),
            "TEMP": str(tmp_dir),
            "HOME": str(home_dir),
            "PYTHONPATH": str(sandbox_path),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def run(
        self,
        path: Path | str,
        targets: Optional[Sequence[str]] = None,
        timeout: float = 120.0,
    ) -> TestSummary:
        sandbox_path = Path(path).resolve()
        start = time.perf_counter()

        with tempfile.TemporaryDirectory(prefix="pytest_run_") as tmp_str:
            tmp_dir = Path(tmp_str)
            xml_path = tmp_dir / "report.xml"
            env = self._build_env(sandbox_path, tmp_dir)

            cmd: List[str] = [
                sys.executable,
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                f"--junitxml={xml_path}",
                "-q",
            ]
            if targets:
                cmd.extend(targets)
            if write_jail_available():
                cmd = _write_jail_prefix([sandbox_path, tmp_dir]) + cmd

            with _read_only_files(sandbox_path):
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(sandbox_path),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    start_new_session=True,
                    preexec_fn=_make_preexec(max(1, int(timeout) + 5)) if resource is not None else None,
                )

                try:
                    out, err = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    return TestSummary(
                        errors=1,
                        duration_s=time.perf_counter() - start,
                        timed_out=True,
                    )

            duration_s = time.perf_counter() - start
            return _parse_junit_xml(xml_path, duration_s, proc.returncode, _output_tail(out, err))
