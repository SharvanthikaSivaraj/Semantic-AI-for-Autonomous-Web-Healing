import json
from pathlib import Path
import re


class OfflineResultsRefused(ValueError):
    """Raised when asked to publish results that did not come from a real-LLM run."""


def update_readme(
    readme_path: Path = Path("README.md"),
    latest_md_path: Path = Path("benchmark/results/latest.md"),
    latest_json_path: Path | None = None,
) -> None:
    """Write the live-LLM benchmark table into the README.

    Refuses anything produced by `--offline` (golden-fix harness validation): those numbers say
    nothing about model quality and must not appear in the README's Results section.
    """
    if not latest_md_path.is_file():
        raise FileNotFoundError(f"Missing {latest_md_path}; run `python -m benchmark.run` (live) first.")
    json_path = latest_json_path or latest_md_path.with_suffix(".json")
    if not json_path.is_file():
        raise OfflineResultsRefused(
            f"Missing {json_path}: cannot prove these results came from a live LLM run; refusing to publish."
        )
    meta = json.loads(json_path.read_text(encoding="utf-8"))
    table = latest_md_path.read_text(encoding="utf-8").strip()
    if meta.get("offline") or meta.get("mode") != "live-llm" or "harness validation" in table.lower():
        raise OfflineResultsRefused(
            "Refusing to write offline/golden results to the README (harness validation, not model quality)."
        )
    if not meta.get("models") or not meta.get("runs") or not meta.get("date"):
        raise OfflineResultsRefused("Results lack model names / run count / date; refusing to publish.")

    readme = readme_path.read_text(encoding="utf-8")
    pattern = re.compile(r"<!-- BENCHMARK:START -->.*?<!-- BENCHMARK:END -->", re.DOTALL)
    replacement = f"<!-- BENCHMARK:START -->\n{table}\n<!-- BENCHMARK:END -->"
    if not pattern.search(readme):
        raise ValueError("README.md missing <!-- BENCHMARK:START --> / <!-- BENCHMARK:END --> markers")

    readme_path.write_text(pattern.sub(lambda _m: replacement, readme, count=1), encoding="utf-8")


if __name__ == "__main__":
    update_readme()
    print("Updated README.md with benchmark/results/latest.md")
