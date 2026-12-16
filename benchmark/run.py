import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv

from benchmark.harness import CASES_DIR, CaseResult, compute_aggregate, results_to_dicts, run_case
from service.diagnosis.gemini_provider import GeminiProvider
from service.diagnosis.groq_provider import GroqProvider
from service.resolution.verifier import check_runner_environment


def _build_markdown(results: List[CaseResult], agg: dict, mode_label: str, offline: bool = False) -> str:
    lines = [
        f"### Benchmark Results ({mode_label})",
        "",
    ]
    if offline:
        lines += [
            "> **Harness validation (golden fixes), not model quality.** Every patch here is the hand-written "
            "golden fix; no LLM was called, so verifier FP/FN rates are not measured.",
            "",
        ]
    lines += [
        "| Case | Category | In Scope | Detected | Located | Verdict | Oracle Pass | Time (s) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r.case_id}` | {r.category} | {r.in_scope} | {r.detected} | "
            f"{r.located_right_func} | `{r.verdict}` | {r.oracle_pass} | {r.duration_s:.2f} |"
        )
    lines.extend(
        [
            "",
            "**Aggregate Summary:**",
            f"- In-scope detected: **{agg['detected']}/{agg['in_scope_cases']}** | Located: **{agg['located']}/{agg['in_scope_cases']}**",
            f"- Verified: **{agg['verified']}/{agg['in_scope_cases']}** | Oracle pass: **{agg['oracle_pass']}/{agg['in_scope_cases']}**",
            (
                "- Verifier FP/FN rates: **n/a** (golden fixes only)"
                if offline
                else f"- Verifier FP rate: **{agg['verifier_fp_rate']:.1%}** | Verifier FN rate: **{agg['verifier_fn_rate']:.1%}**"
            ),
            f"- False incidents on negative controls: **{agg['false_incident_count']}** | Out-of-scope correct decline rate: **{agg['correct_decline_rate']:.1%}**",
            f"- Median time: **{agg['median_seconds']:.2f}s** | Total LLM calls: **{agg['llm_calls']}**",
        ]
    )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Run the Autonomous Web Healing benchmark suite.")
    parser.add_argument("--offline", action="store_true", help="Use golden_fix.json instead of live LLMs.")
    parser.add_argument("--providers", default="gemini,groq", help="Comma-separated LLM providers.")
    parser.add_argument("--runs", type=int, default=1, help="Number of runs per case.")
    parser.add_argument("--cases", default="", help="Comma-separated subset of case IDs.")
    parser.add_argument("--max-llm-calls", type=int, default=200, help="Maximum LLM calls allowed.")
    parser.add_argument("--out", default=None, help="Output JSON path.")
    args = parser.parse_args(argv)

    problem = check_runner_environment()
    if problem:
        print(f"BENCHMARK ABORTED: environment preflight failed.\n  {problem}", file=__import__("sys").stderr)
        return 2

    selected = {c.strip() for c in args.cases.split(",") if c.strip()}
    case_dirs = sorted(
        d for d in CASES_DIR.iterdir()
        if d.is_dir() and (not selected or d.name in selected)
    )

    providers = []
    if not args.offline:
        for p in [x.strip().lower() for x in args.providers.split(",") if x.strip()]:
            if p == "gemini":
                providers.append(GeminiProvider())
            elif p == "groq":
                providers.append(GroqProvider())

    budget = {"used": 0, "max": args.max_llm_calls}
    all_runs: List[List[CaseResult]] = []
    for _ in range(max(1, args.runs)):
        run_results = [
            run_case(d, offline=args.offline, providers=providers, llm_budget=budget)
            for d in case_dirs
        ]
        all_runs.append(run_results)

    latest_results = all_runs[-1]
    agg = compute_aggregate(latest_results)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(args.out) if args.out else Path(f"benchmark/results/{ts}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    models = {p.name: getattr(p, "model_name", None) for p in providers}
    date_label = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    payload = {
        "timestamp": ts,
        "date": date_label,
        "offline": args.offline,
        "mode": "harness-validation-golden" if args.offline else "live-llm",
        "models": models,
        "runs": args.runs,
        "aggregate": agg,
        "cases": results_to_dicts(latest_results),
    }
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.offline:
        label = "harness validation: golden fixes, no LLM"
        md = _build_markdown(latest_results, agg, label, offline=True)
        Path("benchmark/results/latest_offline.md").write_text(md + "\n", encoding="utf-8")
    else:
        model_txt = ", ".join(f"{n}={m or 'unknown'}" for n, m in models.items()) or "no providers"
        label = f"live LLM — models: {model_txt}; {args.runs} run(s); {date_label}"
        md = _build_markdown(latest_results, agg, label)
        Path("benchmark/results/latest.md").write_text(md + "\n", encoding="utf-8")
        Path("benchmark/results/latest.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
