import argparse
from pathlib import Path
from typing import List, Optional, Set

from dotenv import load_dotenv

from service.detection.incident import Incident
from service.diagnosis.code_locator import locate
from service.diagnosis.gemini_provider import GeminiProvider
from service.diagnosis.groq_provider import GroqProvider
from service.diagnosis.llm_provider import DiagnosisService
from service.diagnosis.schema import Diagnosis


def _load_existing_incident_ids(out_path: Path) -> Set[str]:
    if not out_path.exists():
        return set()
    ids: Set[str] = set()
    for line in out_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            diag = Diagnosis.model_validate_json(line)
            ids.add(diag.incident_id)
        except Exception:
            continue
    return ids


def _load_incidents(incidents_path: Path) -> List[Incident]:
    if not incidents_path.exists():
        return []
    incidents: List[Incident] = []
    for line in incidents_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            incidents.append(Incident.model_validate_json(line))
        except Exception:
            continue
    return incidents


def main(argv: Optional[List[str]] = None) -> int:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Diagnose incidents from incidents.jsonl.")
    parser.add_argument("--incidents", default="incidents.jsonl", help="Input incidents JSONL path.")
    parser.add_argument("--out", default="diagnoses.jsonl", help="Output diagnoses JSONL path.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--incident-id", default=None, help="Diagnose only the specified incident ID.")
    group.add_argument("--all", action="store_true", help="Diagnose all un-diagnosed incidents.")
    args = parser.parse_args(argv)

    incidents_path = Path(args.incidents)
    out_path = Path(args.out)

    incidents = _load_incidents(incidents_path)
    if args.incident_id:
        incidents = [i for i in incidents if i.incident_id == args.incident_id]

    already_done = _load_existing_incident_ids(out_path)
    pending = [i for i in incidents if i.incident_id not in already_done]

    if not pending:
        print("No pending incidents to diagnose.")
        return 0

    service = DiagnosisService(providers=[GeminiProvider(), GroqProvider()])

    header = f"{'INCIDENT_ID':<10} {'ROUTE':<20} {'CATEGORY':<14} {'PROVIDER':<9} {'CONF':<5} {'FUNCTION':<18} {'PATCH'}"
    print(header)
    print("-" * len(header))

    with out_path.open("a", encoding="utf-8") as out_f:
        for inc in pending:
            ctx = locate(inc)
            diag = service.diagnose(inc)
            out_f.write(diag.model_dump_json() + "\n")
            out_f.flush()

            func_name = ctx.function_name if ctx else "-"
            patch_flag = "yes" if diag.proposed_patch is not None else "no"
            print(
                f"{inc.incident_id[:8]:<10} {inc.route:<20} {inc.bug_category.value:<14} "
                f"{diag.provider_used:<9} {diag.confidence:<5.2f} {func_name:<18} {patch_flag}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
