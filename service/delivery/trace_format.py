"""Human-readable, sanitized stack traces and display paths for everything a person reads.

Used by REPORT.md, Discord messages and the API (which feeds the dashboard). Every function here
is total: malformed input yields a sanitized fallback, never an exception.
"""
import os
from pathlib import Path
import re
from typing import Iterable, List, Optional, Tuple

from service.diagnosis.context_builder import redact

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_AT_MENTION_RE = re.compile(r"(?<!`)@([A-Za-z0-9_.-]+)")
_FENCE_RUN_RE = re.compile(r"`{3,}|~{3,}")

_FRAME_RE = re.compile(r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>.*))?\s*$')
_PY_LIB_RE = re.compile(r"[/\\]lib[/\\]python\d+(?:\.\d+)?[/\\]", re.IGNORECASE)
_VENV_DIR_NAMES = {".venv", "venv", "env", ".env", "virtualenv", ".virtualenvs", ".tox", ".nox", "__pypackages__"}
# The verifier's throwaway sandbox copy: <tmp>/heal_<id8>_<rand>/repo/<relative path>.
_SANDBOX_COPY_RE = re.compile(r"""[^\s"'(]*[/\\]heal_[0-9A-Za-z]{1,8}_[^/\\\s"']+[/\\]repo[/\\]""")
MAX_LINE_CHARS = 400


def sanitize_markdown(text: str, max_len: int = 2000) -> str:
    """Pipeline for untrusted text: redact secrets, strip HTML comments, neutralize @mentions,
    escape code-fence runs (so text cannot open or close a fence), and cap the length."""
    if not text:
        return ""
    cleaned = redact(text)
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    cleaned = cleaned.replace("<!--", "&lt;!--")  # unterminated comment would hide the rest
    cleaned = _AT_MENTION_RE.sub(r"`@\1`", cleaned)
    cleaned = _FENCE_RUN_RE.sub(lambda m: "".join("\\" + ch for ch in m.group(0)), cleaned)
    return cleaned[:max_len]


# ---------------------------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------------------------
def _variants(path: Optional[str]) -> List[str]:
    """Spellings of one directory: as given, absolute, realpath, and macOS /private-less forms."""
    if not path:
        return []
    out = set()
    for p in (path, os.path.abspath(path), os.path.realpath(path)):
        p = p.rstrip("/\\")
        if len(p) > 1:
            out.add(p)
            if p.startswith("/private/"):
                out.add(p[len("/private"):])
    return sorted(out, key=len, reverse=True)


def _replace_prefix(text: str, prefix: str, repl_dir: str, repl_bare: str) -> str:
    text = re.sub(re.escape(prefix) + r"[/\\]", lambda _m: repl_dir, text)
    return re.sub(re.escape(prefix) + r"(?![\w.\-])", lambda _m: repl_bare, text)


def scrub_paths(text: str, project_root: Optional[str | Path]) -> str:
    """Rewrite absolute paths for display: project files become repo-relative, the verifier's sandbox
    copy becomes repo-relative, $TMPDIR stays `$TMPDIR`, and the home directory becomes `~`."""
    if not text:
        return text or ""
    try:
        text = _SANDBOX_COPY_RE.sub("", text)
        rules = [(r, "", ".") for r in _variants(str(project_root) if project_root is not None else None)]
        tmpdir = os.environ.get("TMPDIR") or ""
        if tmpdir.strip("/\\"):
            rules += [(t, "$TMPDIR/", "$TMPDIR") for t in _variants(tmpdir)]
        rules += [(h, "~/", "~") for h in _variants(str(Path.home()))]
        for prefix, repl_dir, repl_bare in sorted(rules, key=lambda r: len(r[0]), reverse=True):
            text = _replace_prefix(text, prefix, repl_dir, repl_bare)  # most specific prefix wins
        return text
    except Exception:
        return text


def _elide_absolute(shown: str) -> str:
    """Still absolute after rewriting (outside project, home and $TMPDIR): keep only the tail, since
    the full path can name the user (e.g. /private/tmp/<tool>-Users-<name>-...)."""
    if shown.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", shown):
        parts = [p for p in re.split(r"[\\/]", shown) if p]
        return "…/" + "/".join(parts[-2:])
    return shown


def display_path(path: str | Path, project_root: Optional[str | Path]) -> str:
    """One path for display: repo-relative inside the project, else `~`/`$TMPDIR`-based, else `…/<tail>`."""
    try:
        p = Path(path)
        if project_root is not None:
            root = Path(project_root).resolve()
            resolved = p.resolve()
            if resolved == root:
                return "."
            if resolved.is_relative_to(root):
                return resolved.relative_to(root).as_posix()
        return _elide_absolute(scrub_paths(str(p.resolve() if p.is_absolute() else p), project_root))
    except Exception:
        return _elide_absolute(scrub_paths(str(path), project_root))


# ---------------------------------------------------------------------------------------------
# Traces
# ---------------------------------------------------------------------------------------------
def _is_framework_path(path: str, project_root: Optional[str | Path]) -> bool:
    low = path.replace("\\", "/").lower()
    if path.startswith("<"):  # <frozen runpy>, <string>
        return True
    if "site-packages" in low or "dist-packages" in low or _PY_LIB_RE.search(path):
        return True
    parts = [p for p in low.split("/") if p]
    if any(part in _VENV_DIR_NAMES for part in parts[:-1]):
        return True
    # A virtualenv with an unusual name (e.g. `seman313/`) is recognised by its pyvenv.cfg.
    try:
        parent = Path(path).parent
        root = Path(project_root).resolve() if project_root is not None else None
        for _ in range(8):
            if (parent / "pyvenv.cfg").is_file():
                return True
            if root is not None and parent.resolve() == root or parent == parent.parent:
                break
            parent = parent.parent
    except Exception:
        pass
    return False


def _in_project(path: str, project_root: Optional[str | Path]) -> bool:
    if project_root is None:
        return False
    return any(path == r or path.startswith(r + "/") or path.startswith(r + "\\") for r in _variants(str(project_root)))


class _Frame:
    __slots__ = ("header", "body", "path", "framework", "project")

    def __init__(self, header: str, path: str) -> None:
        self.header, self.body, self.path = header, [], path
        self.framework = False
        self.project = False


def _parse(lines: List[str]) -> Tuple[List[object], int]:
    """Items are frames or plain lines (headers, chained-exception separators, exception lines)."""
    items: List[object] = []
    frames = 0
    current: Optional[_Frame] = None
    for line in lines:
        m = _FRAME_RE.match(line)
        if m:
            current = _Frame(line, m.group("path"))
            items.append(current)
            frames += 1
        elif current is not None and line.startswith((" ", "\t")) and line.strip():
            current.body.append(line)
        else:
            current = None
            items.append(line)
    return items, frames


def _cap_line(line: str) -> str:
    return line if len(line) <= MAX_LINE_CHARS else line[: MAX_LINE_CHARS - 1] + "…"


def _cap_total(text: str, max_chars: int) -> str:
    """Trim from the top so the most recent frames and the exception line survive."""
    if len(text) <= max_chars:
        return text
    marker = "... (earlier lines truncated) ...\n"
    return marker + text[-(max_chars - len(marker)):].split("\n", 1)[-1]


def _fallback(raw: str, project_root: Optional[str | Path], max_chars: int) -> str:
    try:
        lines = [_cap_line(ln) for ln in raw.splitlines()[-15:]]
        text = scrub_paths("\n".join(lines), project_root)
        return sanitize_markdown(_cap_total(text, max_chars), max_chars)
    except Exception:
        return "Stack trace unavailable."


def format_trace_for_humans(
    stack_trace: object,
    project_root: Optional[str | Path],
    max_project_frames: int = 6,
    max_chars: int = 3000,
) -> str:
    """Project frames + the exception line, framework frames collapsed, paths rewritten, sanitized.

    Frames from site-packages, the stdlib and virtualenvs are replaced by one
    "... N framework frames hidden ..." line per run. At most `max_project_frames` of the remaining
    frames are shown (the most recent ones, so the last project frame and its source line always
    survive). Output goes through the same redaction / @mention / HTML-comment / code-fence / size
    pipeline as other untrusted text. Never raises.
    """
    try:
        raw = stack_trace if isinstance(stack_trace, str) else ("" if stack_trace is None else str(stack_trace))
        if not raw.strip():
            return "No stack trace captured."
        items, n_frames = _parse(raw.splitlines())
        if n_frames == 0:
            return _fallback(raw, project_root, max_chars)

        frames = [it for it in items if isinstance(it, _Frame)]
        for fr in frames:
            fr.framework = _is_framework_path(fr.path, project_root)
            fr.project = not fr.framework and _in_project(fr.path, project_root)
        shown = [fr for fr in frames if not fr.framework]
        keep = set(map(id, shown[-max(1, max_project_frames):]))
        trimmed = len(shown) - len(keep)

        out: List[str] = []
        hidden = 0

        def flush() -> None:
            nonlocal hidden
            if hidden:
                out.append(f"  ... {hidden} framework frame{'s' if hidden != 1 else ''} hidden ...")
                hidden = 0

        trim_noted = False
        for it in items:
            if isinstance(it, _Frame):
                if it.framework:
                    hidden += 1
                    continue
                if id(it) not in keep:
                    if not trim_noted:
                        flush()
                        out.append(f"  ... {trimmed} earlier frame{'s' if trimmed != 1 else ''} hidden ...")
                        trim_noted = True
                    continue
                flush()
                out.append(_cap_line(it.header))
                out.extend(_cap_line(b) for b in it.body)
            else:
                flush()
                if it.strip():
                    out.append(_cap_line(it))
        flush()

        text = scrub_paths("\n".join(out), project_root)
        return sanitize_markdown(_cap_total(text, max_chars), max_chars)
    except Exception:
        return _fallback(str(stack_trace), project_root, max_chars)


def human_evidence(evidence: Iterable[object], project_root: Optional[str | Path]) -> List[object]:
    """Evidence for display: stack traces formatted, every string path-scrubbed and redacted."""
    out: List[object] = []
    for ev in evidence or []:
        if isinstance(ev, dict):
            item = {}
            for k, v in ev.items():
                if k == "stack_trace" and v:
                    item[k] = format_trace_for_humans(v, project_root)
                elif isinstance(v, str):
                    item[k] = redact(scrub_paths(v, project_root))
                else:
                    item[k] = v
            out.append(item)
        else:
            out.append(redact(scrub_paths(str(ev), project_root)))
    return out


def raw_evidence(evidence: Iterable[object]) -> List[object]:
    """Evidence with original paths but secrets still redacted (authenticated `?raw=1` only)."""
    out: List[object] = []
    for ev in evidence or []:
        if isinstance(ev, dict):
            out.append({k: redact(v) if isinstance(v, str) else v for k, v in ev.items()})
        else:
            out.append(redact(str(ev)))
    return out
