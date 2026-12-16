import argparse
from pathlib import Path
from typing import Dict, List, Optional, Set

from service.detection.incident import Incident
from service.diagnosis.schema import Diagnosis
from service.resolution.schema import VerificationReport
from service.resolution.verifier import VerifierConfig, verify


def _load_jsonl(path: Path, model_cls):
    items = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(model_cls.model_validate_json(line))
        except Exception:
            continue
    return items


def _count_diff_lines(diff: str) -> int:
    return sum(
        1
        for line in diff.splitlines()
        if (line.startswith("+") or line.startswith("-"))
        and not line.startswith("+++")
        and not line.startswith("---")
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify proposed patches in an isolated sandbox.")
    parser.add_argument("--incidents", default="incidents.jsonl")
    parser.add_argument("--diagnoses", default="diagnoses.jsonl")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--out", default="verifications.jsonl")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--diagnosis-id", default=None)
    group.add_argument("--all", action="store_true")
    parser.add_argument("--keep-sandbox", action="store_true")
    args = parser.parse_args(argv)

    incidents: List[Incident] = _load_jsonl(Path(args.incidents), Incident)
    diagnoses: List[Diagnosis] = _load_jsonl(Path(args.diagnoses), Diagnosis)
    existing: List[VerificationReport] = _load_jsonl(Path(args.out), VerificationReport)

    inc_by_id: Dict[str, Incident] = {i.incident_id: i for i in incidents}
    done_diag_ids: Set[str] = {r.diagnosis_id for r in existing}

    pending = [d for d in diagnoses if d.diagnosis_id not in done_diag_ids]
    if args.diagnosis_id:
        pending = [d for d in pending if d.diagnosis_id == args.diagnosis_id]

    if not pending:
        print("No pending diagnoses to verify.")
        return 0

    cfg = VerifierConfig(keep_sandbox=args.keep_sandbox)
    header = (
        f"{'INCIDENT_ID':<10} {'ROUTE':<20} {'STATUS':<11} "
        f"{'REG_R2G':<8} {'FIXED':<6} {'NEW_FAIL':<9} {'DIFF_LINES'}"
    )
    print(header)
    print("-" * len(header))

    out_path = Path(args.out)
    with out_path.open("a", encoding="utf-8") as out_f:
        for diag in pending:
            inc = inc_by_id.get(diag.incident_id)
            if inc is None:
                continue
            report = verify(args.repo, inc, diag, config=cfg)
            out_f.write(report.model_dump_json() + "\n")
            out_f.flush()

            diff_changed = _count_diff_lines(report.diff)
            print(
                f"{inc.incident_id[:8]:<10} {inc.route:<20} {report.status:<11} "
                f"{str(report.regression_red_to_green):<8} {len(report.fixed_existing_tests):<6} "
                f"{len(report.new_failures):<9} {diff_changed}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
