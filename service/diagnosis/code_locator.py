import ast
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import List, Optional, Tuple

from service.detection.incident import AnomalyType, Incident
from service.detection.static_scan import _extract_route_from_decorators

_FRAME_RE = re.compile(r'File "([^"]+)", line (\d+), in ([^\s]+)')
_EXTERNAL_MARKERS = ("site-packages", "dist-packages", "Python.framework", "/lib/python")
_SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "seman313", "node_modules", "tests"}
_MAX_RELATED_LINES = 120


@dataclass(frozen=True)
class CodeContext:
    file: str
    function_name: str
    start_line: int
    end_line: int
    function_source: str
    related_source: str
    route: str


def _safe_resolve(raw_path: str | Path, root: Path) -> Optional[Path]:
    """Resolve raw_path and ensure it stays strictly inside project_root."""
    try:
        p = Path(raw_path)
        candidate = p if p.is_absolute() else (root / p)
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            return None
        if not resolved.is_file():
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _iter_project_py_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in _SKIP_DIRS or part.startswith(".") for part in path.parts):
            continue
        try:
            resolved = path.resolve()
            if resolved.is_relative_to(root) and resolved.is_file():
                files.append(resolved)
        except OSError:
            continue
    return files


def _find_enclosing_function(
    tree: ast.AST,
    line_no: int,
    func_name: Optional[str] = None,
) -> Optional[ast.FunctionDef | ast.AsyncFunctionDef]:
    best: Optional[ast.FunctionDef | ast.AsyncFunctionDef] = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        end = node.end_lineno or node.lineno
        if node.lineno <= line_no <= end:
            if func_name and node.name != func_name:
                continue
            if best is None or (end - node.lineno) < ((best.end_lineno or best.lineno) - best.lineno):
                best = node
    return best


def _extract_import_block(tree: ast.Module, lines: List[str]) -> List[str]:
    out: List[str] = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            end = node.end_lineno or node.lineno
            out.extend(lines[node.lineno - 1 : end])
    return out


def _collect_referenced_names(func_node: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(func_node):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def _extract_related_source(
    file_path: Path,
    tree: ast.Module,
    lines: List[str],
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    root: Path,
) -> str:
    related_lines: List[str] = []
    import_lines = _extract_import_block(tree, lines)
    if import_lines:
        related_lines.append("# Imports:")
        related_lines.extend(import_lines)

    referenced = _collect_referenced_names(func_node)
    model_files = [
        p for p in _iter_project_py_files(root)
        if p != file_path and (p.name == "models.py" or "models" in p.parts)
    ]

    for mpath in model_files:
        try:
            mtext = mpath.read_text(encoding="utf-8")
            mtree = ast.parse(mtext, filename=str(mpath))
        except (OSError, SyntaxError):
            continue
        mlines = mtext.splitlines()
        for node in mtree.body:
            if isinstance(node, ast.ClassDef) and node.name in referenced:
                end = node.end_lineno or node.lineno
                rel_path = mpath.relative_to(root)
                related_lines.append(f"\n# Model {node.name} ({rel_path}):")
                related_lines.extend(mlines[node.lineno - 1 : end])

    if len(related_lines) > _MAX_RELATED_LINES:
        related_lines = related_lines[:_MAX_RELATED_LINES] + ["# ... (truncated)"]
    return "\n".join(related_lines)


def _build_context_from_node(
    file_path: Path,
    root: Path,
    text: str,
    tree: ast.Module,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    route: str,
) -> CodeContext:
    lines = text.splitlines()
    dec_lines = [d.lineno for d in func_node.decorator_list]
    start_line = min(dec_lines + [func_node.lineno])
    end_line = func_node.end_lineno or func_node.lineno
    function_source = "\n".join(lines[start_line - 1 : end_line])
    related_source = _extract_related_source(file_path, tree, lines, func_node, root)
    return CodeContext(
        file=str(file_path.relative_to(root)),
        function_name=func_node.name,
        start_line=start_line,
        end_line=end_line,
        function_source=function_source,
        related_source=related_source,
        route=route,
    )


def _locate_from_stack_trace(incident: Incident, root: Path) -> Optional[Tuple[Path, int, str]]:
    for ev in reversed(incident.evidence):
        trace = ev.get("stack_trace") if isinstance(ev, dict) else None
        if not trace:
            continue
        matches = _FRAME_RE.findall(trace)
        for file_str, line_str, func_name in reversed(matches):
            if any(m in file_str for m in _EXTERNAL_MARKERS):
                continue
            resolved = _safe_resolve(file_str, root)
            if resolved is not None:
                return resolved, int(line_str), func_name
    return None


def _locate_from_static_evidence(incident: Incident, root: Path) -> Optional[Tuple[Path, int, Optional[str]]]:
    for ev in incident.evidence:
        if not isinstance(ev, dict):
            continue
        if "file" in ev and "line" in ev:
            resolved = _safe_resolve(str(ev["file"]), root)
            if resolved is not None:
                return resolved, int(ev["line"]), ev.get("function")
    return None


def _locate_by_route(route: str, root: Path) -> Optional[CodeContext]:
    if not route or route == "unknown":
        return None
    for file_path in _iter_project_py_files(root):
        try:
            text = file_path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(file_path))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if _extract_route_from_decorators(node) == route:
                    return _build_context_from_node(file_path, root, text, tree, node, route)
    return None


def locate(incident: Incident, project_root: Optional[Path | str] = None) -> Optional[CodeContext]:
    """Locate the target function and related context for an Incident within project_root."""
    root_raw = project_root if project_root is not None else (os.getenv("TARGET_APP_PATH") or ".")
    root = Path(root_raw).resolve()

    target: Optional[Tuple[Path, int, Optional[str]]] = None
    if incident.anomaly_type == AnomalyType.STATIC_SCAN:
        target = _locate_from_static_evidence(incident, root)
    else:
        target = _locate_from_stack_trace(incident, root)

    if target is not None:
        file_path, line_no, func_name = target
        try:
            text = file_path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(file_path))
        except (OSError, SyntaxError):
            return None
        func_node = _find_enclosing_function(tree, line_no, func_name=func_name)
        if func_node is None:
            func_node = _find_enclosing_function(tree, line_no, func_name=None)
        if func_node is not None:
            return _build_context_from_node(file_path, root, text, tree, func_node, incident.route)

    # Fallback for incidents without a stack trace (e.g. LATENCY_SPIKE, HIGH_ERROR_RATE).
    return _locate_by_route(incident.route, root)
