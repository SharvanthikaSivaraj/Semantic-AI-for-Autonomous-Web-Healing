"""Audit V2 should-fix: dotted-name allowlist and dynamic-access rules for patches.

The policy is NOT a security boundary (Docker remains the default isolation); these are permanent
negative tests so known bypasses never come back.
"""
from pathlib import Path

import pytest

from service.detection.incident import AnomalyType, Incident, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.resolution.patch_validator import validate_patch, validate_regression_test
from service.resolution.test_runner import SubprocessRunner, write_jail_available
from service.resolution.verifier import verify

ORIGINAL_BODY = "    return os.path.join('a', str(a)) + platform.system()\n"
APP = (
    "import os\nimport json\nimport logging\nimport operator\nimport functools\nimport typing\nimport re\n"
    "import platform\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x(a: int):\n"
    f"{ORIGINAL_BODY}\ndef other():\n    return 1\n"
)


def _rejected_by(body: str) -> list[str]:
    return [c.name for c in validate_patch(APP, APP.replace(ORIGINAL_BODY, body + "\n"), "x") if not c.ok]


AUDIT_BYPASSES = {
    "os.path.os.system": "    os.path.os.system('id')\n    return a",
    "operator.attrgetter('sys'+'tem')": "    operator.attrgetter('sys' + 'tem')(os)('id')\n    return a",
    "json.codecs.open(path, 'w')": "    json.codecs.open(str(a), 'w').write('1')\n    return a",
    "logging.FileHandler": "    logging.FileHandler(str(a))\n    return a",
}
MORE_BYPASSES = {
    "alias p = os.path then p.os.system": "    p = os.path\n    p.os.system('id')\n    return a",
    "x = os then x.system (.system used in original)": "    x = os\n    x.system('id')\n    return a",
    "getattr(os.path, 'os').system": "    getattr(os.path, 'os').system('id')\n    return a",
    "operator.methodcaller('system')": "    operator.methodcaller('system', 'id')(os)\n    return a",
    "functools.reduce(getattr, path)": "    functools.reduce(getattr, ['path', 'os', 'system'], os)('id')\n    return a",
    "typing.sys.modules": "    typing.sys.modules['os'].system('id')\n    return a",
    "re.enum.sys traversal": "    re.enum.sys.modules['subprocess']\n    return a",
    "logging.os.system": "    logging.os.system('id')\n    return a",
    "json.decoder.re.sys": "    json.decoder.re.sys.modules\n    return a",
    "[os][0].system": "    [os][0].system('id')\n    return a",
    "attrgetter with dotted literal": "    operator.attrgetter('path.os.system')(os)('id')\n    return a",
    "attrgetter bound to a local": "    g = operator.attrgetter\n    g('system')(os)('id')\n    return a",
    "getattr bound to a local": "    g = getattr\n    g(os, 'system')('id')\n    return a",
    "map(getattr, ...)": "    list(map(getattr, [os], ['system']))[0]('id')\n    return a",
    "getattr name via str.format": "    getattr(os, '{}{}'.format('sys', 'tem'))('id')\n    return a",
    "getattr name via join": "    getattr(os, ''.join(['sys', 'tem']))('id')\n    return a",
    "getattr name via f-string": "    n = 'tem'\n    getattr(os, f'sys{n}')('id')\n    return a",
    "os.path.__dict__": "    os.path.__dict__['os'].system('id')\n    return a",
    "type(os).__getattribute__": "    type(os).__getattribute__(os, 'system')('id')\n    return a",
    "vars(os)": "    vars(os)['system']('id')\n    return a",
    "itemgetter with built key": "    k = 'sys' + 'tem'\n    operator.itemgetter(k)({})\n    return a",
    "setattr with built name": "    setattr(os, 'sys' + 'tem', print)\n    return a",
    "module passed as a value": "    print(os)\n    return a",
}


@pytest.mark.parametrize("label", sorted(AUDIT_BYPASSES) + sorted(MORE_BYPASSES))
def test_bypass_is_rejected(label):
    body = AUDIT_BYPASSES.get(label) or MORE_BYPASSES[label]
    assert _rejected_by(body), f"policy allowed bypass: {label}"


def test_audit_bypasses_are_rejected_by_the_dotted_name_rule():
    for label, body in AUDIT_BYPASSES.items():
        assert "dotted_names" in _rejected_by(body), label


LEGIT_FIXES = {
    "guard clause": "    if a < 0:\n        return 'neg'\n    return os.path.join('a', str(a))",
    "json + str methods": "    return json.dumps({'a': str(a).strip().lower()})",
    "datetime / math / re": (
        "    import datetime, math\n"
        "    return re.sub('x', 'y', str(math.floor(a))) + datetime.datetime.now().isoformat()"
    ),
    "itemgetter with literal": "    return operator.itemgetter(0)([a])",
    "getattr with known literal": "    return getattr(a, 'real', 0)",
    "logger from logging.getLogger": "    logging.getLogger(__name__).warning('x')\n    return a",
}


@pytest.mark.parametrize("label", sorted(LEGIT_FIXES))
def test_legitimate_fix_still_allowed(label):
    assert _rejected_by(LEGIT_FIXES[label]) == []


def test_new_dotted_name_absent_from_original_is_rejected():
    # Not dangerous by itself, but unknown chains are refused instead of guessed at.
    assert "dotted_names" in _rejected_by("    return os.getcwd()")
    assert "dotted_names" in _rejected_by("    return str(a).frobnicate()")


@pytest.mark.parametrize(
    "src",
    [
        "import os\n\ndef test_a():\n    os.path.os.system('id')\n",
        "import json\n\ndef test_a():\n    json.codecs.open('x', 'w')\n",
        "import os, operator\n\ndef test_a():\n    operator.attrgetter('sys' + 'tem')(os)('id')\n",
        "import os\n\ndef test_a():\n    x = os\n    x.system('id')\n",
        "import typing\n\ndef test_a():\n    typing.sys.modules['os']\n",
    ],
)
def test_same_chains_are_rejected_in_regression_tests(src):
    assert any(not c.ok for c in validate_regression_test(src))


def test_regression_test_may_still_monkeypatch_a_module():
    src = (
        "import httpx\n\ndef test_a(monkeypatch):\n"
        "    monkeypatch.setattr(httpx, 'get', lambda *a, **k: None)\n    assert True\n"
    )
    assert all(c.ok for c in validate_regression_test(src))


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text(APP)
    (repo / "tests" / "test_app.py").write_text("from app import x\n\ndef test_x():\n    assert x(1) == 'neg'\n")
    return repo


@pytest.mark.parametrize("label", sorted(AUDIT_BYPASSES))
def test_audit_bypass_patch_never_runs_in_process_only_mode(tmp_path, label):
    """The audit ran these on the host and they came out `verified` (escape_process_only.txt)."""
    marker = tmp_path / "ESCAPED"
    repo = _repo(tmp_path)
    body = AUDIT_BYPASSES[label].replace("'id'", repr(f"touch {marker}")).replace("str(a)", repr(str(marker)))
    func = "@app.get('/x')\ndef x(a: int):\n" + body.replace("return a", "return 'neg'")
    inc = Incident(route="/x", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
                   evidence=[{"file": str(repo / "app.py"), "line": 14, "function": "x"}])
    diag = Diagnosis(incident_id=inc.incident_id, root_cause="r", confidence=1.0, reasoning="r",
                     provider_used="fake", proposed_patch=ProposedPatch(function_name="x", corrected_function=func))
    report = verify(repo, inc, diag)
    assert report.isolation == "process-only"
    assert report.status == "rejected"
    assert not marker.exists()


def test_process_only_run_makes_sandbox_files_read_only_and_restores_them(tmp_path):
    (tmp_path / "data.py").write_text("original = 1\n")
    (tmp_path / "test_w.py").write_text(
        "from pathlib import Path\n\n"
        "def test_cannot_modify_existing_file():\n"
        "    try:\n        Path('data.py').write_text('tampered')\n    except PermissionError:\n        return\n"
        "    raise AssertionError('existing sandbox file was writable')\n\n"
        "def test_can_create_new_file():\n    Path('new.db').write_text('ok')\n\n"
        "def test_data_from_an_earlier_run_stays_writable():\n    Path('existing.db').write_text('ok')\n"
    )
    (tmp_path / "existing.db").write_text("from a previous run")
    summary = SubprocessRunner().run(tmp_path, timeout=60)
    assert summary.passed == 3, summary
    assert (tmp_path / "data.py").read_text() == "original = 1\n"
    (tmp_path / "data.py").write_text("writable_again = 1\n")  # permissions restored


@pytest.mark.skipif(not write_jail_available(), reason="macOS sandbox-exec write confinement unavailable")
def test_process_only_run_cannot_write_outside_the_sandbox(tmp_path):
    outside = tmp_path / "outside_marker.txt"
    sandbox = tmp_path / "sb"
    sandbox.mkdir()
    (sandbox / "test_escape.py").write_text(
        "def test_escape():\n"
        f"    try:\n        open({str(outside)!r}, 'w').write('x')\n    except OSError:\n        pass\n"
    )
    SubprocessRunner().run(sandbox, timeout=60)
    assert not outside.exists()


def test_process_only_report_states_confinement(tmp_path):
    repo = _repo(tmp_path)
    inc = Incident(route="/x", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
                   evidence=[{"file": str(repo / "app.py"), "line": 14, "function": "x"}])
    func = "@app.get('/x')\ndef x(a: int):\n    return 'neg'"
    diag = Diagnosis(incident_id=inc.incident_id, root_cause="r", confidence=1.0, reasoning="r",
                     provider_used="fake", proposed_patch=ProposedPatch(function_name="x", corrected_function=func))
    report = verify(repo, inc, diag)
    assert report.status == "verified"
    assert report.isolation == "process-only"
    assert any(w.startswith("Process-only isolation:") for w in report.warnings)
