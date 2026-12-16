import ast
import difflib
import os
from pathlib import Path
import tempfile
import textwrap
from typing import Optional, Tuple


class StalePatchError(Exception):
    """Raised when the target function source has changed since diagnosis."""


class PatchApplyError(Exception):
    """Raised when a patch cannot be located or applied cleanly."""


def _find_function_node(
    tree: ast.AST,
    function_name: str,
) -> Optional[ast.FunctionDef | ast.AsyncFunctionDef]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
            return node
    return None


def _normalize_source(src: str) -> str:
    return "\n".join(line.rstrip() for line in src.strip().splitlines())


def apply_function_patch_text(
    original_text: str,
    function_name: str,
    expected_original_source: str,
    corrected_function: str,
    relative_file: str = "file.py",
) -> Tuple[str, str]:
    """Replace only `function_name` in `original_text` and return (new_text, unified_diff)."""
    try:
        tree = ast.parse(original_text, filename=relative_file)
    except SyntaxError as exc:
        raise PatchApplyError(f"Original file failed to parse: {exc}") from exc

    func_node = _find_function_node(tree, function_name)
    if func_node is None:
        raise StalePatchError(f"Function '{function_name}' no longer exists in {relative_file}")

    dec_lines = [d.lineno for d in func_node.decorator_list]
    start_line = min(dec_lines + [func_node.lineno])
    end_line = func_node.end_lineno or func_node.lineno

    original_lines = original_text.splitlines()
    current_func_lines = original_lines[start_line - 1 : end_line]
    current_func_src = "\n".join(current_func_lines)

    if _normalize_source(current_func_src) != _normalize_source(expected_original_source):
        raise StalePatchError(
            f"Source of '{function_name}' in {relative_file} changed since diagnosis."
        )

    first_line = original_lines[start_line - 1]
    indent = first_line[: len(first_line) - len(first_line.lstrip(" \t"))]

    dedented = textwrap.dedent(corrected_function.strip("\n"))
    reindented_lines = [
        f"{indent}{line}" if line.strip() else "" for line in dedented.splitlines()
    ]

    new_lines = original_lines[: start_line - 1] + reindented_lines + original_lines[end_line:]
    new_text = "\n".join(new_lines)
    if original_text.endswith("\n"):
        new_text += "\n"

    diff_lines = difflib.unified_diff(
        original_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{relative_file}",
        tofile=f"b/{relative_file}",
    )
    return new_text, "".join(diff_lines)


def apply_function_patch(
    sandbox_path: Path | str,
    relative_file: str,
    function_name: str,
    expected_original_source: str,
    corrected_function: str,
) -> Tuple[str, str]:
    """Replace only `function_name` in `sandbox_path/relative_file` and return (new_text, unified_diff)."""
    root = Path(sandbox_path).resolve()
    target_file = (root / relative_file).resolve()
    if not target_file.is_relative_to(root) or not target_file.is_file():
        raise PatchApplyError(f"Target file not found inside sandbox: {relative_file}")

    original_text = target_file.read_text(encoding="utf-8")
    new_text, diff = apply_function_patch_text(
        original_text=original_text,
        function_name=function_name,
        expected_original_source=expected_original_source,
        corrected_function=corrected_function,
        relative_file=relative_file,
    )

    # Atomic write within the target directory.
    fd, tmp_name = tempfile.mkstemp(dir=target_file.parent, prefix=".patch_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            tmp_f.write(new_text)
        os.replace(tmp_name, target_file)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

    return new_text, diff
