# Security & Threat Model

## 1. Untrusted Inputs & Prompt Injection
All runtime stack traces, request metadata, source code comments, and historical review reasons are treated as **untrusted data**:
- `agent/middleware.py` captures only query parameter **keys** (never values), path params, `content_length`, `user_agent`, and `has_auth_header` boolean. `Authorization`, `Cookie`, `X-API-Key`, and request bodies are never stored.
- `service/diagnosis/context_builder.py` scrubs `*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*` env values, Bearer tokens, API-key patterns, and emails before building prompts.
- Prompts wrap all data in per-prompt random-nonce delimiters (`<<<NAME:<nonce>>>`) with an explicit `UNTRUSTED DATA` directive; forged boundaries, lookalike brackets and role-marker lines inside untrusted text are neutralized and each field is length-capped.
- LLM outputs are parsed into strict Pydantic schemas and AST-validated (`service/resolution/patch_validator.py`): only the target function may change, signatures are preserved, diff size is capped, and a best-effort AST denylist (an early filter, **not** a security boundary; it can be bypassed) blocks `eval`, `exec`, `compile`, `__import__`, `os.system`, `os.popen`, `os.remove`/`unlink`/`rmdir`/`rename`, `shutil.rmtree`, `subprocess.*`, `socket.*`, `ctypes.*`, `pickle.loads`, write-mode `open()`, and `os.environ`/`os.getenv`. A dotted-name allowlist additionally requires every attribute chain in the corrected function to already appear in the original file or a small safe list (closing re-export chains such as `os.path.os.system` or `json.codecs.open`), and dynamic attribute construction (`getattr` with non-literal names, `operator.attrgetter`/`methodcaller` with non-trivial arguments, `functools.reduce`, module objects passed as values) is denied. All of this is an early filter, not a boundary.

## 2. LLM-Generated Code Execution
- **Default (`RUNNER=auto`)**: Docker if usable (`isolation: container`); otherwise verification refuses unless `ALLOW_UNSAFE_SUBPROCESS_RUNNER=1`, which selects the process-only runner (`isolation: process-only`, stamped on every report). The process-only runner runs `pytest` inside a temporary `shutil.copytree` sandbox with a scrubbed environment allowlist (no API keys or tokens), hard wall-clock timeout (`os.killpg` on timeout), and POSIX `resource.setrlimit` caps; the copy's code and test-config files are read-only during each run and, on macOS where `sandbox-exec` works, writes outside the copy and a private temp dir are denied (each report states which applied). This is **process-level isolation** and is **not** a security boundary against deliberately hostile code.
- **Container (`RUNNER=docker` or auto-selected)**: runs `pytest` inside an ephemeral container (`--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 256`, `--memory 1g`, `--cpus 1`, a non-root user (the host user's uid, or 65534 if the service runs as root), `/tmp` as a noexec tmpfs, no Docker socket, no host environment). Only the throwaway sandbox **copy** is mounted, read-write at `/work` (so apps can create files such as a SQLite database next to their code); the real repository is never mounted. Verified in CI by the `docker-runner` job (`pytest -m docker`).

## 3. Read-Only Target Repository Guarantee
- No service code path, container, or CI job writes to the target repository (no git write commands, no GitHub API, no write tokens). Patched code is executed during verification: with `isolation: container` it cannot reach the host filesystem; with `process-only` it could. `PROPOSALS_DIR` may be `<repo>/proposals`.
- In Docker Compose, the target repository is mounted `:ro` (`/target:ro`).
- Proposals are written only to `PROPOSALS_DIR` (`proposals/<id>/`); humans inspect and apply patches manually with `git apply`.
- Enforced by static AST/grep guards (`tests/delivery/test_delivery.py`), Compose/CI guards, and file-hash tests.

## 4. API Authentication & Demo Mode
- All authenticated endpoints require `X-API-Key` verified with `hmac.compare_digest`. Startup fails closed if `SERVICE_API_KEY` is unset, a known placeholder/example value, shorter than 24 characters, or low-variety (`service/key_policy.py`); placeholder LLM keys mark that provider unavailable. `/health` exposes only booleans and warning codes; details are at `/diagnostics` (authenticated). `/docs`, `/redoc`, `/openapi.json` are disabled unless `DEBUG_DOCS=1`, and then still require the key.
- `DEMO_MODE=1` returns `403` on all mutating endpoints (`/approve`, `/reject`, `/outcome`, `/rerun`) and enables `/public/incidents` and `/public/stats` (redacted summaries incl. the diff, behind an in-memory rate limiter). Without `DEMO_MODE=1` the `/public/*` endpoints return `404`.
- `DISCORD_WEBHOOK_URL` is never logged or included in exceptions; all Discord payloads set `"allowed_mentions": {"parse": []}`.

## 5. Known Limitations
- Python / FastAPI applications only; single-application scope.
- `SubprocessRunner` relies on OS process isolation and is opt-in only; use Docker for untrusted workloads.
- Silent business-logic bugs without runtime signals or static AST patterns are out of scope.
