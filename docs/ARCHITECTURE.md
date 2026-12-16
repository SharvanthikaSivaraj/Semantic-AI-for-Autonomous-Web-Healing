# Architecture

## 4-Layer Pipeline & Feedback Loop

```text
Target App (agent/middleware.py)
        │  AppEvent JSON lines (events.jsonl)
        ▼
Detection (service/detection/)
  • EventWatcher + BaselineStore (5m rolling window, event-time)
  • Rules: NEW_EXCEPTION, HIGH_ERROR_RATE, LATENCY_SPIKE
  • AST static_scan: off_by_one, missing_timeout, raw_dict_subscript
        │  Incident
        ▼
Diagnosis (service/diagnosis/)
  • code_locator (stack trace / static evidence / route decorator)
  • context_builder (redaction + RepositoryHistoryProvider)
  • GeminiProvider -> GroqProvider fallback + AST output validation
        │  Diagnosis (proposed_patch + optional regression_test)
        ▼
Resolution (service/resolution/)
  • Sandbox (read-only copytree) + apply_function_patch
  • Static safety checks (scope, signature, diff cap, AST denylist)
  • SubprocessRunner / DockerRunner (pre-tests, red->green, post-tests)
        │  VerificationReport
        ▼
Knowledge Store & Delivery (service/knowledge/, service/delivery/)
  • SQLite (WAL, foreign keys) + ProposalWriter (proposals/<id>/)
  • DiscordNotifier + Streamlit Dashboard (HTTP-only)
        │  Human approves (applies patch manually) or rejects (feeds history)
        ▼
Post-Apply Monitor (service/monitor.py)
  • Watches APPROVED incidents on event stream + static rescans
  • Recurrence -> FIX_FAILED | Clean window -> RESOLVED
```

## Incident State Machine

```text
PENDING ──► PENDING_APPROVAL ──► APPROVED ──► RESOLVED
   │               │                │
   │               ▼                ├──► FIX_FAILED (recurrence)
   │           REJECTED             └──► REJECTED
   ▼
NEEDS_ATTENTION ──► (rerun) ──► PENDING
```

## Where Guarantees Are Enforced
- **No repo writes**: `Sandbox` (`shutil.copytree`), `ProposalWriter` (path validation), `/target:ro` Compose mount, `.github/workflows/ci.yml` (`contents: read`), and `test_static_guard_no_git_writes_or_github_api_in_service`.
- **Fail-closed auth**: `service/main.py` lifespan rejects empty, placeholder, short (< 24) and low-variety `SERVICE_API_KEY` values (`service/key_policy.py`).
- **LLM safety**: `patch_validator.py` AST denylist, dotted-name allowlist and dynamic-access rules (an early filter, **not a security boundary**) + `test_runner.py` scrubbed env / timeout / rlimits / read-only code files / `DockerRunner` (the actual boundary).
- **Evidence validity**: `verifier.py` returns `error` when the baseline run collected 0 tests, hit a collection error or crashed (`failed` for an invalid post-patch run).
- **Crash safety**: incidents are persisted before they are queued and before the log offset is saved; `Pipeline.recover()` requeues `PENDING` work on startup.
