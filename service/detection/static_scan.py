import ast
import os
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.scope import excluded_dirs, is_excluded

_HTTP_CLIENTS = {"httpx", "requests"}
_HTTP_METHODS = {"get", "post", "request"}
_ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "options", "head", "api_route"}


def _extract_route_from_decorators(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    for dec in func_node.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
            if dec.func.attr in _ROUTE_METHODS and dec.args:
                first_arg = dec.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                    return first_arg.value
    return "unknown"


def _is_len_minus_one(node: ast.AST) -> bool:
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Sub):
        return False
    if not (isinstance(node.right, ast.Constant) and node.right.value == 1):
        return False
    return (
        isinstance(node.left, ast.Call)
        and isinstance(node.left.func, ast.Name)
        and node.left.func.id == "len"
    )


def _is_timeoutless_http_call(node: ast.Call) -> bool:
    if not isinstance(node.func, ast.Attribute):
        return False
    if node.func.attr not in _HTTP_METHODS:
        return False
    if not (isinstance(node.func.value, ast.Name) and node.func.value.id in _HTTP_CLIENTS):
        return False
    return not any(kw.arg == "timeout" for kw in node.keywords)


class _StaticVisitor(ast.NodeVisitor):
    def __init__(self, file_path: Path, lines: List[str]) -> None:
        self.file_path = file_path
        self.lines = lines
        self.incidents: List[Incident] = []
        self._func_stack: List[tuple[str, str]] = []

    def _current_context(self) -> tuple[str, str]:
        if self._func_stack:
            return self._func_stack[-1]
        return ("<module>", "unknown")

    def _record(
        self,
        rule: str,
        line_no: int,
        bug_category: BugCategory,
        severity: Severity,
    ) -> None:
        func_name, route = self._current_context()
        source_line = self.lines[line_no - 1].strip() if 0 < line_no <= len(self.lines) else ""
        file_str = str(self.file_path)
        self.incidents.append(
            Incident(
                route=route,
                anomaly_type=AnomalyType.STATIC_SCAN,
                severity=severity,
                bug_category=bug_category,
                signature=f"static|{rule}|{file_str}:{line_no}",
                evidence=[
                    {
                        "rule": rule,
                        "file": file_str,
                        "line": line_no,
                        "function": func_name,
                        "source": source_line,
                    }
                ],
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append((node.name, _extract_route_from_decorators(node)))
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_stack.append((node.name, _extract_route_from_decorators(node)))
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_Subscript(self, node: ast.Subscript) -> None:
        # BUG-04: slice whose upper bound is len(x) - 1.
        if isinstance(node.slice, ast.Slice) and node.slice.upper is not None:
            if _is_len_minus_one(node.slice.upper):
                self._record("off_by_one", node.lineno, BugCategory.OFF_BY_ONE, Severity.MEDIUM)
        # BUG-01: raw dict literal subscripting (fragile KeyError-prone pattern).
        if isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Dict):
            self._record("raw_dict_subscript", node.lineno, BugCategory.VALIDATION, Severity.MEDIUM)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # BUG-05: httpx/requests call without explicit timeout=.
        if _is_timeoutless_http_call(node):
            self._record("missing_timeout", node.lineno, BugCategory.TIMEOUT, Severity.MEDIUM)
        self.generic_visit(node)


def _iter_python_files(paths: Iterable[Path], exclude: Sequence[str] = ()) -> List[Path]:
    files: List[Path] = []
    for p in paths:
        if p.is_file() and p.suffix == ".py":
            files.append(p)
        elif p.is_dir():
            found: List[Path] = []
            for dirpath, dirnames, filenames in os.walk(p):
                here = Path(dirpath)
                # Prune hidden dirs, caches, virtualenvs (pyvenv.cfg) and excluded directories.
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith(".")
                    and d not in ("__pycache__", "node_modules", "site-packages")
                    and not (here / d / "pyvenv.cfg").exists()
                    and not is_excluded((here / d).relative_to(p).parts, exclude)
                ]
                found.extend(here / f for f in filenames if f.endswith(".py"))
            files.extend(sorted(found))
    return files


def scan_source(paths: List[Path], exclude: Optional[Sequence[str]] = None) -> List[Incident]:
    """Scan Python source files using AST rules and return static Incidents.

    Directories in `exclude` (default: SCAN_EXCLUDE plus benchmark/audit/docs/proposals) are skipped
    when walking a directory; explicitly listed files are always scanned.
    """
    skip = excluded_dirs() if exclude is None else exclude
    incidents: List[Incident] = []
    for file_path in _iter_python_files(paths, skip):
        try:
            text = file_path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(file_path))
        except (OSError, SyntaxError, ValueError):  # ValueError covers UnicodeDecodeError
            continue
        visitor = _StaticVisitor(file_path=file_path, lines=text.splitlines())
        visitor.visit(tree)
        incidents.extend(visitor.incidents)
    return incidents
