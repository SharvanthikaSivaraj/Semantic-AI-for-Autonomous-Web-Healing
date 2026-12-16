import json
from pathlib import Path
import shutil

import pytest

from benchmark.harness import CASES_DIR, compute_aggregate, run_case
from service.resolution.test_runner import SubprocessRunner


def test_benchmark_cases_structure_and_negative_controls(tmp_path: Path):
    case_dirs = sorted(d for d in CASES_DIR.iterdir() if d.is_dir())
    assert len(case_dirs) >= 22

    # Verify negative controls produce zero incidents.
    for neg_id in ("neg_01", "neg_02"):
        res = run_case(CASES_DIR / neg_id, offline=True)
        assert res.false_incidents == 0
        assert res.oracle_pass is True


@pytest.mark.slow
def test_benchmark_offline_all_cases_and_buggy_vs_golden_oracle(tmp_path: Path):
    runner = SubprocessRunner()
    case_dirs = sorted(d for d in CASES_DIR.iterdir() if d.is_dir())
    results = []

    for cdir in case_dirs:
        meta = json.loads((cdir / "case.json").read_text(encoding="utf-8"))

        if meta["in_scope"]:
            # Buggy app must FAIL oracle_tests.py (except state_01/02 where 1st call passes, 2nd fails in same process).
            buggy_copy = tmp_path / f"buggy_{meta['id']}"
            shutil.copytree(cdir, buggy_copy)
            buggy_oracle = runner.run(buggy_copy, targets=["oracle_tests.py"], timeout=20.0)
            assert buggy_oracle.failed + buggy_oracle.errors > 0, f"{meta['id']} buggy app passed oracle!"

        res = run_case(cdir, offline=True)
        results.append(res)
        if meta["in_scope"]:
            assert res.verdict == "verified", f"{meta['id']} verdict={res.verdict}"
            assert res.oracle_pass is True, f"{meta['id']} failed oracle after golden fix!"
        elif meta["category"] != "none":
            assert res.correct_decline is True

    agg = compute_aggregate(results)
    assert agg["oracle_pass"] == agg["in_scope_cases"]
    assert agg["verifier_fp_rate"] == 0.0
    assert agg["false_incident_count"] == 0


def test_update_readme_refuses_offline_results_and_accepts_live(tmp_path):
    import json

    import pytest

    from benchmark.update_readme import OfflineResultsRefused, update_readme

    readme = tmp_path / "README.md"
    readme.write_text("x\n<!-- BENCHMARK:START -->\nold\n<!-- BENCHMARK:END -->\ny\n", encoding="utf-8")
    md = tmp_path / "latest.md"
    js = tmp_path / "latest.json"

    md.write_text("### Benchmark Results (harness validation: golden fixes, no LLM)\n", encoding="utf-8")
    js.write_text(json.dumps({"offline": True, "mode": "harness-validation-golden"}), encoding="utf-8")
    with pytest.raises(OfflineResultsRefused):
        update_readme(readme, md, js)
    assert "old" in readme.read_text(encoding="utf-8")  # untouched

    # an offline table smuggled in with live-looking metadata is still refused by its content
    js.write_text(json.dumps({"offline": False, "mode": "live-llm", "models": {"g": "m"}, "runs": 1, "date": "2026-01-01"}), encoding="utf-8")
    with pytest.raises(OfflineResultsRefused):
        update_readme(readme, md, js)

    js.unlink()
    md.write_text("### Benchmark Results (live LLM — models: g=m; 1 run(s); 2026-01-01)\n", encoding="utf-8")
    with pytest.raises(OfflineResultsRefused):  # no metadata -> cannot prove it is live
        update_readme(readme, md, js)

    js.write_text(json.dumps({"offline": False, "mode": "live-llm", "models": {"g": "m"}, "runs": 1, "date": "2026-01-01"}), encoding="utf-8")
    update_readme(readme, md, js)
    assert "live LLM" in readme.read_text(encoding="utf-8")
