import argparse
import ast
import json
from pathlib import Path
import sys
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from service.detection.incident import Incident
from service.diagnosis.code_locator import locate
from service.diagnosis.schema import Diagnosis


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


def _patch_parses(diag: Diagnosis) -> bool:
    if diag.proposed_patch is None:
        return False
    try:
        ast.parse(diag.proposed_patch.corrected_function)
        return True
    except SyntaxError:
        return False


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate diagnosis accuracy against expected_bugs.json.")
    parser.add_argument("--incidents", default="incidents.jsonl")
    parser.add_argument("--diagnoses", default="diagnoses.jsonl")
    parser.add_argument("--expected", default="tests/fixtures/expected_bugs.json")
    args = parser.parse_args(argv)

    expected: Dict[str, dict] = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    incidents: List[Incident] = _load_jsonl(Path(args.incidents), Incident)
    diagnoses: List[Diagnosis] = _load_jsonl(Path(args.diagnoses), Diagnosis)
    diag_by_inc = {d.incident_id: d for d in diagnoses}

    located_ok = 0
    category_ok = 0
    patches_produced = 0
    patches_parse = 0
    total = len(expected)

    for bug_id, spec in expected.items():
        route = spec["route"]
        exp_cat = spec["bug_category"]
        exp_func = spec["function"]

        matching = [i for i in incidents if i.route == route]
        inc = matching[-1] if matching else None
        diag = diag_by_inc.get(inc.incident_id) if inc else None

        ctx = locate(inc) if inc else None
        is_located = bool(ctx and ctx.function_name == exp_func)
        is_cat_ok = bool(inc and inc.bug_category.value == exp_cat)
        has_patch = bool(diag and diag.proposed_patch is not None)
        parses = bool(diag and _patch_parses(diag))

        located_ok += int(is_located)
        category_ok += int(is_cat_ok)
        patches_produced += int(has_patch)
        patches_parse += int(parses)

        print(f"=== {bug_id} ({route}) ===")
        print(
            f"  located_right_func={is_located} (got {ctx.function_name if ctx else None}, expected {exp_func}) | "
            f"category_ok={is_cat_ok} | patch={has_patch} | parses={parses}"
        )
        if diag:
            print(f"  provider={diag.provider_used} conf={diag.confidence:.2f} root_cause={diag.root_cause}")
        else:
            print("  diagnosis=missing")

    print(
        f"\nSummary: {located_ok}/{total} located, {category_ok}/{total} category correct, "
        f"{patches_produced}/{total} patches produced, {patches_parse}/{total} patches parse"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
