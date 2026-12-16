import ast
from dataclasses import dataclass
import difflib
from functools import lru_cache
import importlib
import inspect
import os
import sys
from typing import Dict, List, Optional, Set, Tuple

from service.resolution.allowlists import SAFE_DOTTED, SAFE_DOTTED_MODULES, SAFE_METHODS
from service.resolution.schema import Check

# --------------------------------------------------------------------------------------
# NOTE: THIS POLICY IS NOT A SECURITY BOUNDARY.
# The denylist, the dotted-name allowlist and the dynamic-access rules below are an early,
# best-effort filter that rejects obviously dangerous LLM output before any code runs. Python
# is too dynamic to be sandboxed by static inspection; a determined attacker will find a
# bypass. The real boundary is the container runner (isolation == "container"), which remains
# the default. Never rely on this module alone.
# --------------------------------------------------------------------------------------
DANGEROUS_BUILTIN_CALLS: Set[str] = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
# Names that may not even be *referenced* (aliasing / indirection such as `f = eval`).
FORBIDDEN_NAMES: Set[str] = {
    "eval", "exec", "compile", "__import__", "__builtins__", "builtins", "importlib",
    "globals", "locals", "vars", "breakpoint",
}
DANGEROUS_MODULE_PREFIXES: Set[str] = {
    "subprocess", "socket", "ctypes", "multiprocessing", "importlib", "builtins", "shutil",
    "pickle", "marshal", "pty", "signal", "resource", "fcntl", "mmap", "code", "codeop",
    "runpy", "imp", "pkgutil", "zipimport", "cffi", "webbrowser", "smtplib", "ftplib",
    "telnetlib", "http.server", "socketserver",
}
# `os.<name>` (resolved through import aliases) that write, spawn, or touch secrets.
DANGEROUS_OS_ATTRS: Set[str] = {
    "system", "popen", "remove", "unlink", "rmdir", "removedirs", "rename", "renames", "replace",
    "mkdir", "makedirs", "chmod", "chown", "chdir", "chroot", "kill", "killpg", "fork", "forkpty",
    "putenv", "unsetenv", "symlink", "link", "truncate", "write", "open", "environ", "environb",
    "getenv", "getenvb", "startfile"
}
DANGEROUS_OS_PREFIXES: Tuple[str, ...] = ("exec", "spawn", "posix_spawn", "popen")
DANGEROUS_DOTTED_CALLS: Set[str] = {
    "shutil.rmtree", "pickle.loads", "pickle.load", "io.open", "codecs.open", "builtins.open",
    "sys.modules", "sys.settrace", "sys.setprofile", "sys.exit", "sys._getframe",
    "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
}
DANGEROUS_ENV_ATTRS: Set[str] = {"os.environ", "os.getenv", "os.environb"}
NETWORK_CLIENT_MODULES: Set[str] = {
    "httpx", "requests", "urllib", "aiohttp", "socket", "http", "urllib3", "ftplib", "smtplib",
}
# Attribute names that write to the filesystem when called on pathlib.Path-like objects.
PATH_WRITE_ATTRS: Set[str] = {
    "write_text", "write_bytes", "unlink", "rmdir", "rename", "mkdir", "touch", "symlink_to",
    "hardlink_to", "chmod", "lchmod", "chown",
}
# Dunder attributes that enable sandbox escapes. Anything dunder outside SAFE_DUNDERS is denied.
SAFE_DUNDERS: Set[str] = {"__name__", "__doc__", "__len__", "__init__", "__enter__", "__exit__"}
REFLECTION_CALLS: Set[str] = {"getattr", "setattr", "delattr", "hasattr"}
WRITE_MODE_CHARS: Set[str] = {"w", "a", "x", "+"}

# Imports that a patched function may add without human attention, in addition to anything the
# original file already imports. Override with PATCH_SAFE_IMPORTS=a,b,c or ValidationConfig.
DEFAULT_SAFE_IMPORTS: frozenset = frozenset(
    {
        "json", "re", "math", "datetime", "decimal", "fractions", "typing", "collections",
        "itertools", "functools", "enum", "dataclasses", "uuid", "string", "time", "copy",
        "statistics", "operator", "logging", "textwrap", "numbers", "__future__",
    }
)


# Calls/references that build attribute access dynamically.
REFLECTION_FUNCS: Set[str] = {"getattr", "setattr", "delattr", "hasattr"}
OPERATOR_GETTERS: Set[str] = {"operator.attrgetter", "operator.methodcaller", "operator.itemgetter"}
ALWAYS_FORBIDDEN_CALLS: Set[str] = {"functools.reduce"}
# Modules that are real, documented aliases (os.path is posixpath/ntpath).
_MODULE_ALIASES_OK: Set[str] = {"os.path"}
# Stdlib modules the validator itself may import to inspect a dotted path. Never derived from patch
# text: importing an arbitrary module (e.g. `antigravity`) can have side effects.
_INSPECTABLE_MODULES: frozenset = SAFE_DOTTED_MODULES | {
    "os", "sys", "json", "logging", "io", "codecs", "pathlib", "functools", "operator", "uuid", "time",
    "copy", "enum", "dataclasses", "textwrap", "numbers", "random", "hashlib", "base64", "csv",
    "tempfile", "glob", "fnmatch", "shlex", "platform", "warnings", "contextlib", "abc", "inspect",
    "types", "traceback", "pprint", "struct", "bisect", "heapq", "html", "secrets", "string",
}
_MISSING = object()


def _env_safe_imports() -> frozenset:
    raw = os.getenv("PATCH_SAFE_IMPORTS", "")
    return DEFAULT_SAFE_IMPORTS | frozenset(x.strip() for x in raw.split(",") if x.strip())


@dataclass(frozen=True)
class ValidationConfig:
    allow_signature_change: bool = False
    max_changed_lines: int = 60
    safe_imports: Optional[frozenset] = None  # None -> DEFAULT_SAFE_IMPORTS + PATCH_SAFE_IMPORTS env


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent:
            return f"{parent}.{node.attr}"
    return None


def _alias_map(*trees: ast.AST) -> Dict[str, str]:
    """Map local names to the dotted thing they import (handles `import os as o`, `from os import system as s`).

    Simple re-bindings of an imported name (`x = os`, `p = os.path`) are followed too, so `x.system`
    resolves to `os.system`.
    """
    aliases: Dict[str, str] = {}
    assigns: List[ast.Assign] = []
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.Name, ast.Attribute)):
                assigns.append(node)
    for _ in range(3):  # a few passes resolve short chains like `a = os; b = a.path`
        for node in assigns:
            dotted = _dotted_name(node.value)
            if not dotted or dotted.split(".")[0] not in aliases:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id not in aliases:
                    aliases[target.id] = _resolve(dotted, aliases)
    return aliases


def _resolve(dotted: str, aliases: Dict[str, str]) -> str:
    head, _, rest = dotted.partition(".")
    target = aliases.get(head)
    if target is None:
        return dotted
    return f"{target}.{rest}" if rest else target


def _mode_is_write(call_node: ast.Call, positional_index: int) -> bool:
    mode_node: Optional[ast.AST] = None
    if len(call_node.args) > positional_index:
        mode_node = call_node.args[positional_index]
    else:
        for kw in call_node.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    if mode_node is None:
        return False
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in mode_node.value for ch in WRITE_MODE_CHARS)
    return True  # non-literal mode: cannot prove it is read-only


def _is_write_open(call_node: ast.Call, aliases: Optional[Dict[str, str]] = None) -> bool:
    if isinstance(call_node.func, ast.Name) and call_node.func.id == "open":
        return _mode_is_write(call_node, 1)
    if isinstance(call_node.func, ast.Attribute) and call_node.func.attr == "open":
        root = _chain_root(call_node.func)
        if isinstance(root, ast.Name) and root.id in (aliases or {}):
            return _mode_is_write(call_node, 1)  # module function: io.open(path, "w"), codecs.open(...)
        return _mode_is_write(call_node, 0)  # method: Path(...).open("w")
    return False


def _module_is_dangerous(resolved: str) -> bool:
    return any(resolved == m or resolved.startswith(f"{m}.") for m in DANGEROUS_MODULE_PREFIXES)


def _scan_ast_denylist(
    node: ast.AST,
    forbid_network: bool = False,
    aliases: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Best-effort early filter. NOT a security boundary (see module comment)."""
    aliases = dict(aliases or {})
    aliases.update(_alias_map(node))
    violations: List[str] = []
    call_func_ids = {id(c.func) for c in ast.walk(node) if isinstance(c, ast.Call)}
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            if child.id in FORBIDDEN_NAMES:
                violations.append(f"Forbidden name reference: {child.id}")
            elif child.id == "open" and id(child) not in call_func_ids:
                violations.append("Forbidden open alias (open referenced without being called)")
        if isinstance(child, ast.Call):
            func = child.func
            dotted = _dotted_name(func)
            resolved = _resolve(dotted, aliases) if dotted else None
            if resolved:
                if resolved in DANGEROUS_BUILTIN_CALLS:
                    violations.append(f"Forbidden builtin call: {resolved}()")
                elif resolved in DANGEROUS_DOTTED_CALLS:
                    violations.append(f"Forbidden call: {resolved}()")
                elif resolved in DANGEROUS_ENV_ATTRS:
                    violations.append(f"Forbidden environment access: {resolved}()")
                elif resolved.startswith("os.") and (
                    resolved.split(".")[1] in DANGEROUS_OS_ATTRS
                    or resolved.split(".")[1].startswith(DANGEROUS_OS_PREFIXES)
                ):
                    violations.append(f"Forbidden os call: {resolved}()")
                elif _module_is_dangerous(resolved):
                    violations.append(f"Forbidden module call: {resolved}()")
                elif forbid_network and any(
                    resolved == m or resolved.startswith(f"{m}.") for m in NETWORK_CLIENT_MODULES
                ):
                    violations.append(f"Forbidden network call in regression test: {resolved}()")
            if isinstance(func, ast.Attribute) and func.attr in PATH_WRITE_ATTRS:
                violations.append(f"Forbidden filesystem write method: .{func.attr}()")
            if _is_write_open(child, aliases):
                violations.append("Forbidden open() with write/append mode")
            if isinstance(func, ast.Name) and func.id in REFLECTION_CALLS or (
                resolved in REFLECTION_CALLS if resolved else False
            ):
                name_arg = child.args[1] if len(child.args) >= 2 else None
                if not (isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str)):
                    violations.append("Forbidden reflection with non-literal attribute name")
                elif name_arg.value.startswith("__") or name_arg.value in DANGEROUS_OS_ATTRS | PATH_WRITE_ATTRS | {
                    "system", "popen", "eval", "exec", "environ", "modules",
                }:
                    violations.append(f"Forbidden reflection on attribute {name_arg.value!r}")
            if isinstance(func, (ast.Subscript, ast.Lambda)):
                violations.append("Forbidden indirect call through subscript/lambda")
            if isinstance(func, ast.Call):
                inner = _dotted_name(func.func)
                if inner and _resolve(inner, aliases) in REFLECTION_CALLS | {"__import__"}:
                    violations.append("Forbidden call of a dynamically resolved callable")
        elif isinstance(child, ast.Attribute):
            if child.attr.startswith("__") and child.attr.endswith("__") and child.attr not in SAFE_DUNDERS:
                violations.append(f"Forbidden dunder attribute: {child.attr}")
            dotted = _dotted_name(child)
            if dotted:
                resolved = _resolve(dotted, aliases)
                if resolved in DANGEROUS_ENV_ATTRS or resolved in ("sys.modules", "os.environ"):
                    violations.append(f"Forbidden environment reference: {resolved}")
                head = resolved.split(".")[0]
                if head == "os" and resolved.count(".") >= 1:
                    attr = resolved.split(".")[1]
                    if attr in DANGEROUS_OS_ATTRS or attr.startswith(DANGEROUS_OS_PREFIXES):
                        violations.append(f"Forbidden os reference: os.{attr}")
                if resolved in DANGEROUS_DOTTED_CALLS and resolved != "sys.modules":
                    violations.append(f"Forbidden reference: {resolved}")
        elif isinstance(child, ast.Import):
            for alias in child.names:
                if _module_is_dangerous(alias.name):
                    violations.append(f"Forbidden import: {alias.name}")
        elif isinstance(child, ast.ImportFrom):
            mod = child.module or ""
            if _module_is_dangerous(mod):
                violations.append(f"Forbidden import from: {mod}")
            if mod == "os":
                bad = [
                    a.name for a in child.names
                    if a.name in DANGEROUS_OS_ATTRS or a.name.startswith(DANGEROUS_OS_PREFIXES) or a.name == "*"
                ]
                if bad:
                    violations.append("Forbidden os secret/process import")
            if mod in ("sys",) and any(a.name in ("modules", "settrace", "setprofile") for a in child.names):
                violations.append("Forbidden sys import")
            if any(a.name == "open" for a in child.names):
                violations.append(f"Forbidden open alias import from {mod}")
    return sorted(set(violations))


def _chain_root(node: ast.AST) -> ast.AST:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node


@lru_cache(maxsize=1024)
def _walk_module_path(dotted: str) -> Optional[Tuple[bool, bool]]:
    """Resolve `mod.a.b` against the real module without importing new third-party code.

    Returns (reaches_reexported_module, all_public_non_module) or None if it cannot be resolved.
    Only modules already in sys.modules or listed in _INSPECTABLE_MODULES are inspected.
    """
    head, _, rest = dotted.partition(".")
    if not rest:
        return None
    if head in sys.modules:
        obj = sys.modules[head]
    elif head in _INSPECTABLE_MODULES:
        try:
            obj = importlib.import_module(head)
        except Exception:
            return None
    else:
        return None
    path = head
    reexported = False
    public_non_module = True
    for seg in rest.split("."):
        parent_name = getattr(obj, "__name__", None) if inspect.ismodule(obj) else None
        obj = getattr(obj, seg, _MISSING)
        path = f"{path}.{seg}"
        if obj is _MISSING:
            return None
        if seg.startswith("_"):
            public_non_module = False
        if inspect.ismodule(obj):
            public_non_module = False
            # A real submodule is named parent.seg; anything else is a module the parent merely imported.
            if path not in _MODULE_ALIASES_OK and parent_name is not None and obj.__name__ != f"{parent_name}.{seg}":
                reexported = True
    return reexported, public_non_module


def _safe_dotted(resolved: str) -> bool:
    if resolved in SAFE_DOTTED:
        return True
    head = resolved.split(".", 1)[0]
    if head not in SAFE_DOTTED_MODULES:
        return False
    walked = _walk_module_path(resolved)
    return walked is not None and walked == (False, True)


def _known_attr_names(tree: ast.AST) -> Set[str]:
    """Every attribute-like name the original file already uses or defines."""
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.keyword) and node.arg:
            names.add(node.arg)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in REFLECTION_FUNCS:
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                names.add(node.args[1].value)
    for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        for stmt in cls.body:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [getattr(stmt, "target", None)]
            names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _resolved_dotted_names(tree: ast.AST, aliases: Dict[str, str]) -> Set[str]:
    out: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            dotted = _dotted_name(node)
            if dotted:
                out.add(_resolve(dotted, aliases))
    return out


def _plain_identifier(value: object) -> bool:
    return isinstance(value, str) and value.isidentifier() and not value.startswith("_")


def _scan_dynamic_access(
    node: ast.AST, aliases: Dict[str, str], known_attrs: Optional[Set[str]] = None
) -> List[str]:
    """Deny dynamic attribute/call construction and module traversal through re-exports.

    `known_attrs` (patch mode): literal attribute names must also be ones the original file uses or
    SAFE_METHODS. Without it (regression-test mode) only the shape of the literal is checked.
    """
    violations: List[str] = []
    call_funcs = {id(c.func) for c in ast.walk(node) if isinstance(c, ast.Call)}
    # `import x` / `import x as y` bind module objects (from-imports always resolve to a dotted name).
    module_names = {k for k, v in aliases.items() if "." not in v}
    monkeypatch_args = {
        id(c.args[0]) for c in ast.walk(node)
        if known_attrs is None and isinstance(c, ast.Call) and c.args
        and isinstance(c.func, ast.Attribute) and c.func.attr in ("setattr", "delattr")
    }
    attr_bases = {id(a.value) for a in ast.walk(node) if isinstance(a, ast.Attribute)}

    def literal_ok(name: object) -> bool:
        if not _plain_identifier(name):
            return False
        return known_attrs is None or name in known_attrs or name in SAFE_METHODS

    for child in ast.walk(node):
        if isinstance(child, (ast.Name, ast.Attribute)):
            dotted = _dotted_name(child)
            resolved = _resolve(dotted, aliases) if dotted else None
            if resolved and id(child) not in call_funcs:
                if resolved in REFLECTION_FUNCS or resolved in OPERATOR_GETTERS or resolved in ALWAYS_FORBIDDEN_CALLS:
                    violations.append(f"Forbidden reference to {resolved} as a value")
            if isinstance(child, ast.Attribute) and dotted:
                root = _chain_root(child)
                if isinstance(root, ast.Name) and root.id in aliases:
                    walked = _walk_module_path(_resolve(dotted, aliases))
                    if walked is not None and walked[0]:
                        violations.append(f"Forbidden module traversal through a re-export: {_resolve(dotted, aliases)}")
        if (
            isinstance(child, ast.Name)
            and child.id in module_names
            and isinstance(child.ctx, ast.Load)
            and id(child) not in attr_bases
            and id(child) not in monkeypatch_args  # tests: monkeypatch.setattr(httpx, "get", fake)
        ):
            violations.append(f"Forbidden use of module object {child.id!r} as a value")
        if not isinstance(child, ast.Call):
            continue
        dotted = _dotted_name(child.func)
        resolved = _resolve(dotted, aliases) if dotted else None
        if resolved in ALWAYS_FORBIDDEN_CALLS:
            violations.append(f"Forbidden call: {resolved}()")
        elif resolved in REFLECTION_FUNCS:
            name_arg = child.args[1] if len(child.args) >= 2 else None
            if not isinstance(name_arg, ast.Constant) or not literal_ok(name_arg.value):
                violations.append(f"Forbidden {resolved}() with a non-literal, private or unknown attribute name")
        elif resolved in ("operator.attrgetter", "operator.methodcaller"):
            names = child.args if resolved == "operator.attrgetter" else child.args[:1]
            if (
                not names
                or child.keywords and resolved == "operator.attrgetter"
                or not all(isinstance(a, ast.Constant) and literal_ok(a.value) for a in names)
            ):
                violations.append(f"Forbidden {resolved}() with non-trivial arguments")
        elif resolved == "operator.itemgetter":
            if not child.args or not all(
                isinstance(a, ast.Constant) and isinstance(a.value, (str, int)) for a in child.args
            ):
                violations.append("Forbidden operator.itemgetter() with non-literal arguments")
    return sorted(set(violations))


def _scan_dotted_allowlist(
    func_node: ast.AST, orig_tree: ast.AST, patched_aliases: Dict[str, str], known_attrs: Set[str]
) -> List[str]:
    """Every dotted name in the corrected function must already exist in the original file or be safe.

    Chains rooted at an imported name must match a dotted name of the original file exactly (after
    alias resolution) or SAFE_DOTTED. Chains rooted at anything else (locals, call results, literals,
    module-level objects) may only use attribute names the original file already uses, or SAFE_METHODS.
    """
    orig_dotted = _resolved_dotted_names(orig_tree, _alias_map(orig_tree))
    violations: List[str] = []
    for node in ast.walk(func_node):
        if not isinstance(node, ast.Attribute):
            continue
        root = _chain_root(node)
        dotted = _dotted_name(node)
        if isinstance(root, ast.Name) and root.id in patched_aliases and dotted:
            resolved = _resolve(dotted, patched_aliases)
            if resolved not in orig_dotted and not _safe_dotted(resolved):
                violations.append(f"Dotted name not in the original file or the safe list: {resolved}")
        elif node.attr not in known_attrs and node.attr not in SAFE_METHODS and node.attr not in SAFE_DUNDERS:
            violations.append(f"Attribute .{node.attr} is not used in the original file or the safe list")
    return sorted(set(violations))


NEEDS_ATTENTION_PREFIX = "Needs attention:"


def _imported_modules(tree: ast.AST) -> Set[str]:
    mods: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods.update(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            mods.add(n.module)
    return mods


def _extract_param_signature(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> Tuple[List[str], Optional[str], List[str], Optional[str]]:
    args = func_node.args
    pos = [a.arg for a in args.posonlyargs] + [a.arg for a in args.args]
    kwonly = [a.arg for a in args.kwonlyargs]
    vararg = args.vararg.arg if args.vararg else None
    kwarg = args.kwarg.arg if args.kwarg else None
    return pos, vararg, kwonly, kwarg


def _import_set(tree: ast.Module) -> Set[str]:
    return {
        ast.dump(node)
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
    }


def _non_import_non_target_dumps(tree: ast.Module, target_name: str) -> List[str]:
    dumps: List[str] = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == target_name:
            continue
        dumps.append(ast.dump(node))
    return dumps


def _find_func(tree: ast.AST, name: str) -> Optional[ast.FunctionDef | ast.AsyncFunctionDef]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def validate_patch(
    original_file_text: str,
    patched_file_text: str,
    function_name: str,
    config: Optional[ValidationConfig] = None,
) -> List[Check]:
    """Run static safety and scope checks on a patched file before running tests."""
    cfg = config or ValidationConfig()
    checks: List[Check] = []

    try:
        orig_tree = ast.parse(original_file_text)
    except SyntaxError as exc:
        return [Check(name="syntax", ok=False, detail=f"Original file syntax error: {exc}")]

    try:
        patched_tree = ast.parse(patched_file_text)
        checks.append(Check(name="syntax", ok=True, detail="Patched file parses cleanly."))
    except SyntaxError as exc:
        checks.append(Check(name="syntax", ok=False, detail=f"Syntax error in patched file: {exc}"))
        return checks

    # Scope check: only target function (and optionally additive imports) may change.
    orig_other = _non_import_non_target_dumps(orig_tree, function_name)
    patched_other = _non_import_non_target_dumps(patched_tree, function_name)
    if orig_other != patched_other:
        checks.append(
            Check(
                name="scope",
                ok=False,
                detail="Patch modified nodes outside the target function.",
            )
        )
    else:
        orig_imports = _import_set(orig_tree)
        patched_imports = _import_set(patched_tree)
        removed_imports = orig_imports - patched_imports
        added_imports = patched_imports - orig_imports
        if removed_imports:
            checks.append(Check(name="scope", ok=False, detail="Patch removed existing imports."))
        elif added_imports:
            checks.append(
                Check(
                    name="scope",
                    ok=True,
                    detail=f"Warning: patch added {len(added_imports)} new import(s).",
                )
            )
        else:
            checks.append(Check(name="scope", ok=True, detail="Only target function changed."))

    # Signature check.
    orig_func = _find_func(orig_tree, function_name)
    patched_func = _find_func(patched_tree, function_name)
    if patched_func is None:
        checks.append(Check(name="signature", ok=False, detail=f"Function '{function_name}' missing."))
        return checks

    if orig_func is not None and not cfg.allow_signature_change:
        if _extract_param_signature(orig_func) != _extract_param_signature(patched_func):
            checks.append(
                Check(
                    name="signature",
                    ok=False,
                    detail=f"Parameter signature of '{function_name}' changed.",
                )
            )
        else:
            checks.append(Check(name="signature", ok=True, detail="Signature unchanged."))
    else:
        checks.append(Check(name="signature", ok=True, detail="Signature check passed."))

    # Diff size cap.
    diff_lines = list(
        difflib.unified_diff(
            original_file_text.splitlines(),
            patched_file_text.splitlines(),
            lineterm="",
        )
    )
    changed_count = sum(
        1
        for line in diff_lines
        if (line.startswith("+") or line.startswith("-"))
        and not line.startswith("+++")
        and not line.startswith("---")
    )
    if changed_count > cfg.max_changed_lines:
        checks.append(
            Check(
                name="diff_size",
                ok=False,
                detail=f"Diff too large: {changed_count} changed lines > {cfg.max_changed_lines}.",
            )
        )
    else:
        checks.append(Check(name="diff_size", ok=True, detail=f"{changed_count} changed lines."))

    # Decorators (e.g. the route path) must not change.
    if orig_func is not None and [ast.dump(d) for d in orig_func.decorator_list] != [
        ast.dump(d) for d in patched_func.decorator_list
    ]:
        checks.append(Check(name="decorators", ok=False, detail=f"Decorators of '{function_name}' changed."))
    else:
        checks.append(Check(name="decorators", ok=True, detail="Decorators unchanged."))

    # New imports: only modules the file already imports plus a small safe set pass silently.
    allowed = {m.split(".")[0] for m in _imported_modules(orig_tree)} | set(
        cfg.safe_imports if cfg.safe_imports is not None else _env_safe_imports()
    )
    new_mods = sorted(
        {m.split(".")[0] for m in _imported_modules(patched_func)}
        | {m.split(".")[0] for m in _imported_modules(patched_tree) - _imported_modules(orig_tree)}
    )
    unlisted = [m for m in new_mods if m and m not in allowed]
    if unlisted:
        checks.append(
            Check(
                name="imports",
                ok=True,
                detail=f"{NEEDS_ATTENTION_PREFIX} patch introduces non-allowlisted import(s): {', '.join(unlisted)}",
            )
        )
    else:
        checks.append(Check(name="imports", ok=True, detail="No non-allowlisted imports."))

    # AST denylist on the corrected function (early filter only, NOT a security boundary).
    patched_aliases = _alias_map(patched_tree)
    violations = _scan_ast_denylist(patched_func, forbid_network=False, aliases=patched_aliases)
    if violations:
        checks.append(Check(name="denylist", ok=False, detail="; ".join(violations)))
    else:
        checks.append(Check(name="denylist", ok=True, detail="No forbidden AST patterns."))

    # Dotted-name allowlist and dynamic-access rules (also NOT a security boundary).
    known_attrs = _known_attr_names(orig_tree)
    policy = _scan_dotted_allowlist(patched_func, orig_tree, patched_aliases, known_attrs)
    policy += _scan_dynamic_access(patched_func, patched_aliases, known_attrs)
    if policy:
        checks.append(Check(name="dotted_names", ok=False, detail="; ".join(sorted(set(policy)))))
    else:
        checks.append(Check(name="dotted_names", ok=True, detail="All dotted names allowlisted."))

    return checks


def validate_regression_test(test_source: str) -> List[Check]:
    """Validate a generated regression test before writing it to the sandbox."""
    checks: List[Check] = []
    try:
        tree = ast.parse(test_source)
        checks.append(Check(name="test_syntax", ok=True, detail="Regression test parses cleanly."))
    except SyntaxError as exc:
        checks.append(Check(name="test_syntax", ok=False, detail=f"Syntax error: {exc}"))
        return checks

    has_test = any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
        for node in ast.walk(tree)
    )
    if not has_test:
        checks.append(Check(name="has_test_func", ok=False, detail="No test_* function found."))
    else:
        checks.append(Check(name="has_test_func", ok=True, detail="Found test_* function."))

    aliases = _alias_map(tree)
    violations = _scan_ast_denylist(tree, forbid_network=True, aliases=aliases)
    violations += _scan_dynamic_access(tree, aliases)
    if violations:
        checks.append(Check(name="test_denylist", ok=False, detail="; ".join(violations)))
    else:
        checks.append(Check(name="test_denylist", ok=True, detail="No forbidden test patterns."))

    return checks
