# Semantic-AI-for-Autonomous-Web-Healing
---
# Motive
Every developer, especially solo developers and small teams, eventually deals with the same draining cycle: an error occurs in production, someone has to dig through logs and stack traces to figure out what broke and why, manually trace it to a line of code, write a fix, test it, and deploy it, often under time pressure and at odd hours. This cycle is costly, exhausting, and pulls developer focus away from building new features.

Existing observability tools such as Datadog, New Relic, and Sentry are excellent at telling you that something broke and where, but they stop short of explaining why in plain language or suggesting an actual fix. Enterprise AIOps platforms that go further are prohibitively expensive and built for large organizations with dedicated DevOps teams, putting them out of reach for students, indie developers, and small businesses.

The motive behind this project is to close that gap: build a lightweight, self-hostable tool that does not just monitor an application but actively reasons about failures the way an experienced engineer would, and proposes a reviewed, tested fix — making intelligent debugging assistance accessible to anyone running a small web application, not just organizations with large infrastructure budgets.

---
## Introduction

This project implements a self-healing assistant for web applications. It is composed of a lightweight agent embedded in a target application and a companion backend service that watches for errors and performance anomalies, uses a large language model to perform root-cause diagnosis grounded in the application's actual source code and prior incidents, verifies proposed whole-function patches in an isolated sandbox, and delivers reviewable proposal bundles (`proposals/<id>/`) plus Discord alerts and a Streamlit review dashboard.

**Read-only repository policy:** The service's own code never writes to your target repository—no git commits, no branches, no PRs, and no GitHub tokens. It only reads your source files and produces verified proposal bundles that you review and apply yourself with `git apply`. *Caveat:* verification executes the patched code and tests; with the container runner (`isolation: container`) that code cannot touch your files, but with the process-only fallback it runs with your user's filesystem access (see [Known limitations](#known-limitations)). The proposals directory may also live at `<repo>/proposals`.

The system is deliberately scoped as a single-application tool rather than a multi-tenant SaaS platform, self-hostable by a developer, with a permanent human-in-the-loop checkpoint before any fix is applied to production code.

The architecture is organized into five functional layers:

- **Capture**: Intercepts and records errors and metrics from the target application in real time.
- **Detect**: Identifies statistical anomalies and packages them into structured incident reports.
- **Diagnose**: Uses an LLM grounded in source code and incident history to explain the root cause and propose a patch.
- **Resolve**: Tests the proposed patch in an isolated temporary copy and writes a reviewable proposal bundle (`fix.patch`, `REPORT.md`, `meta.json`, optional `regression_test.py`) for human review.
- **Monitor**: Watches approved incidents post-apply for recurrences (`FIX_FAILED`) or clean traffic (`RESOLVED`).

A persistent Knowledge Store underpins all five layers, recording every incident, diagnosis, patch, and outcome to enable the system's diagnostic quality to improve over its operational lifetime.

---

## System Architecture Overview

### Folder / Repository Structure

The repository is organized into these top-level directories:

- **agent/** — The capture middleware, packaged as a pip-installable Python library.
- **service/** — The backend service containing detection, diagnosis, resolution, knowledge store, and delivery modules.
- **demo_app/** — A deliberately vulnerable test application used to validate and demonstrate the system.
- **dashboard/** — Streamlit review dashboard (talks to the service only through its HTTP API).
- **benchmark/** — 22-case benchmark (hidden oracle tests, golden fixes, negative controls) and its runner.
- **scripts/** — Traffic generator, diagnosis evaluation, Compose smoke test.
- **tests/** — Offline unit/integration test suite; **docs/** — architecture and deployment notes.
- **infra/** — Dockerfiles, Docker Compose definition, Caddyfile. CI lives in `.github/workflows/ci.yml`; the environment template is `.env.example` at the repository root.
---
### Shared Event Schema

Before any module is written, the shared event schema must be defined. This JSON structure is the contract between every layer and must remain stable once agreed upon.

It includes:

- Unique event identifier
- ISO timestamp
- HTTP route and method
- HTTP status code
- Response latency in milliseconds
- Exception type and message if present
- Full stack trace if present
- Sanitized snapshot of request metadata

Any layer that produces or consumes events must adhere strictly to this schema.
---
### How It Works

```text
Request reaches target application
        ↓
Capture middleware records structured JSON event (events.jsonl)
        ↓
Detection engine computes rolling baselines & runs AST static_scan
        ↓
Diagnosis service enriches incident with source code and reviewed history
        ↓
LLM produces root-cause explanation and a corrected function (whole-function replacement)
        ↓
Resolution engine verifies patch in an isolated temp copy (pre-tests -> patch -> post-tests)
        ↓
ProposalWriter writes proposals/<id>/ bundle; Discord & Dashboard notify human
        ↓
Human reviews, applies patch manually with `git apply`, and marks Approved/Rejected
        ↓
Post-apply monitor watches for recurrence (FIX_FAILED) or clean window (RESOLVED)
```

---

## Results

<!-- BENCHMARK:START -->
_No real-LLM benchmark results have been recorded yet._ Run `python -m benchmark.run --providers gemini,groq` (needs API keys); `python -m benchmark.update_readme` then publishes the table here together with the model names, run count and date. It refuses to publish `--offline` output.
<!-- BENCHMARK:END -->

> **About `python -m benchmark.run --offline`:** this applies the hand-written golden fixes and checks that the harness, verifier and oracle tests agree (22 cases: 18 in scope, 2 out of scope, 2 negative controls). It is **harness validation, not model quality**: no LLM is called, so verifier false-positive/false-negative rates are not measured. Its output goes to `benchmark/results/latest_offline.md`.

---

## Quick Start

Run **every command from the repository root**. The demo app, the service and the dashboard find each other through relative paths (`events.jsonl`, `.env`), so they must share that working directory.

### 1. Prerequisites
- **Python 3.10 or newer.** Check with `python3 --version`. On macOS and most Linux distributions the command is `python3`; a bare `python` may not exist or may be Python 2. Once a virtual environment is activated (step 2), `python` inside it is the right interpreter.
- `git` (to apply proposals).
- Optional: **Docker**, the default way to run patched code in isolation (see step 4).
- Optional: a **Gemini or Groq API key**. Without one you can still see the full flow with the offline demo ([Try it without API keys](#try-it-without-api-keys)).

### 2. Install
```zsh
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pip install -e .           # REQUIRED: installs the `agent` package the demo app imports
```

### 3. Configure `.env`
```zsh
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
Paste the printed value after `SERVICE_API_KEY=` in `.env`. The service **refuses to start** with an empty, placeholder, short (< 24 characters) or low-variety key.

Optionally set `GEMINI_API_KEY` and/or `GROQ_API_KEY`. Placeholder values count as "no key". `.env.example` is already set up for the bundled demo: `TARGET_APP_PATH=.` (this repository) and `TEST_PATHS=demo_app/tests` (the tests run before and after each patch). For your own app, point `TARGET_APP_PATH` at its repository root and `TEST_PATHS` at its test directories.

### 4. Choose how patches are verified
Verification runs the patched code and the app's tests:
- **Docker (default, isolated):** if Docker is running, the service uses it automatically. Build the runner image once:
  `docker build -f infra/Dockerfile.runner -t web-healing-runner:latest .`
- **No Docker (process-only, NOT isolated):** add `ALLOW_UNSAFE_SUBPROCESS_RUNNER=1` to `.env`. Patched code then runs as your user (see [Known limitations](#known-limitations)). Every report is stamped `isolation: process-only`.

With neither, verification refuses and returns `error`.

### 5. Start everything: four terminals
In each new terminal, first `cd` to the repository root and run `source .venv/bin/activate`.

| Terminal | Command | What it is |
|---|---|---|
| **Terminal 1** | `uvicorn demo_app.main:app --port 8000` | The demo app with five seeded bugs ([BUGS.md](BUGS.md)) |
| **Terminal 2** | `uvicorn service.main:app --host 127.0.0.1 --port 8100` | The healing service (watches `events.jsonl`) |
| **Terminal 3** | `streamlit run dashboard/app.py` | Review dashboard: open **http://localhost:8501** |
| **Terminal 4** | the commands below | Triggering bugs and checking results |

Terminals 1–3 keep running; stop them with Ctrl+C. `verification_ready` must be `true`; `warnings` lists codes such as `process_only_isolation` or `no_llm_provider` (see [Troubleshooting](#troubleshooting)). When Terminal 2 starts it runs a static scan, which already reports **BUG-01**, **BUG-04** and **BUG-05**: these need no traffic. Check that it is healthy:
```zsh
curl http://127.0.0.1:8100/health
# {"status":"ok","verification_ready":true,"llm_available":true,"warnings":["process_only_isolation"]}
```

### 6. Trigger the seeded bugs (Terminal 4)
All at once: `python scripts/traffic.py --mode bugs` (sends BUG-02, BUG-03 and BUG-05 twice each; `ReadError` on the second round is expected, because the demo app closes the connection after each crash). Or one at a time:

| Bug | How to trigger it | Detected by |
|---|---|---|
| BUG-01 `/products` | nothing to do (returns 200) | static scan at service start |
| BUG-02 `/orders` | `curl -X POST "http://127.0.0.1:8000/orders?product_id=9999&quantity=1"` | runtime `AttributeError` |
| BUG-03 `/orders/{id}` | `curl http://127.0.0.1:8000/orders/9999` | runtime `AttributeError` |
| BUG-04 `/report` | nothing to do (silent off-by-one) | static scan at service start |
| BUG-05 `/health-check` | `curl http://127.0.0.1:8000/health-check` (needs internet; takes about 5 s) | static scan, plus runtime timeout |

Within a few seconds of an incident (plus LLM latency) it shows up in the dashboard. You can also list incidents with the API:
```zsh
export SERVICE_API_KEY=$(grep '^SERVICE_API_KEY=' .env | cut -d= -f2-)
curl -s -H "X-API-Key: $SERVICE_API_KEY" http://127.0.0.1:8100/incidents
```

### 7. Review and apply a proposal
A verified fix moves the incident to `PENDING_APPROVAL` and writes a bundle to **`proposals/<first 8 characters of the incident id>/`**: `fix.patch`, `REPORT.md`, `meta.json`, and `regression_test.py` when one was validated. The dashboard shows the same content with download buttons. To apply a fix (the tool never does this for you):
```zsh
git apply --check proposals/<id>/fix.patch && git apply proposals/<id>/fix.patch
python -m pytest demo_app/tests      # the fixed bug's test now passes
git apply -R proposals/<id>/fix.patch  # undo
```
Then click **Approve** (or **Reject** with a reason) in the dashboard. Approval only records your decision and starts the post-apply monitor, which marks the incident `RESOLVED` after clean traffic or `FIX_FAILED` if the error recurs. Restart Terminal 1 so the demo app runs the patched code.

### Docker Compose
```zsh
cp .env.example .env   # then set SERVICE_API_KEY as in step 3
docker compose -f infra/docker-compose.yml up -d --build
```
Inside Compose the service has no Docker socket, so its runner is process-only by explicit opt-in and reports are stamped `isolation: process-only`. CI (`.github/workflows/ci.yml`) runs lint and the offline test suite with `contents: read`.

---

## Try it without API keys

```zsh
python scripts/demo_offline.py --allow-process-only
```
This runs the real pipeline on the demo app: capture, detection, location, sandboxed verification and proposal bundles. The **hand-written golden fixes** in `tests/fixtures/golden_patches.json` stand in for the LLM. It prints a results table and the directory holding the proposal bundles; everything goes to a fresh temporary directory and your checkout is not modified. `--allow-process-only` enables process-only verification for this run only. Leave it out if Docker and the runner image are set up.

> **This is not a model-quality result.** The fixes are known-good answers written by hand, so the demo shows that the plumbing works, not that an LLM can find these fixes.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Refusing to start: SERVICE_API_KEY is not set` / `is a known placeholder` / `is too short` / `has too little character variety` | Generate a key with `python -c "import secrets; print(secrets.token_urlsafe(32))"` and put it in `.env` as `SERVICE_API_KEY=<value>`. Example values from docs or tests are always rejected. |
| `/health` shows `"verification_ready": false` with `runner_preflight_failed`; startup log says "Verification environment problem" | The runner's Python cannot import `agent` or your app. Run `python -m pip install -e .` in the same virtualenv that runs the service. With Docker, (re)build the runner image (step 4). `curl -H "X-API-Key: $SERVICE_API_KEY" http://127.0.0.1:8100/diagnostics` shows the detailed message. |
| `/health` shows `runner_unavailable`; reports say "Verification refused: No container runtime is available" | Docker is missing or not running, and process-only is off. Install and start Docker (and build the runner image), or add `ALLOW_UNSAFE_SUBPROCESS_RUNNER=1` to `.env` if you accept process-only isolation. `RUNNER=docker` without a usable Docker also refuses. |
| `docker: command not found` | Docker is not installed. Use the process-only opt-in above, or `scripts/demo_offline.py --allow-process-only`. |
| Verification `error`: "Baseline test run is invalid: pytest collected 0 tests" (or "collection error", "runner crashed") | Nothing ran before the patch, so nothing can be verified. Point `TARGET_APP_PATH` at the app's repository root and `TEST_PATHS` at test directories that pass collection. `benchmark/`, `audit/`, `docs/` and `proposals/` are never collected; add more directories with `SCAN_EXCLUDE`. |
| Incidents appear but go to `NEEDS_ATTENTION` with no proposal; `/health` warns `no_llm_provider` | No usable LLM key (placeholders count as none). Add a real `GEMINI_API_KEY`/`GROQ_API_KEY`, or use the offline demo. Also check `MAX_LLM_CALLS_PER_DAY` / `MAX_INCIDENTS_PER_HOUR` (the reason is "budget exceeded"). |
| No incidents appear at all | 1) Run Terminal 1 and Terminal 2 from the repository root so both use the same `events.jsonl`. 2) On its first start the service skips events already in an existing `events.jsonl`; send new requests (or start once with `python -m service.main --from-start`). 3) BUG-01 and BUG-04 never produce runtime events; they come from the startup scan. 4) Repeats of the same error are counted on the existing incident (`occurrence_count`) instead of creating new ones. |
| Dashboard shows "API unavailable" or 401 | The service (Terminal 2) is not running, or the dashboard was started from another directory and did not find `.env`. |
| `python: command not found` | Use `python3` until the virtualenv is activated. |

---

## Known limitations

- **Python / FastAPI only**: Capture middleware, AST locator, and static scanner target Python FastAPI/Starlette apps.
- **Single-application scope**: Designed for one target application per service instance.
- **LLM quality is unmeasured**: no live benchmark has been recorded yet (see [Results](#results)); the offline demo and `benchmark.run --offline` use golden fixes.
- **Verification is only as good as the target's tests**: it needs at least one test that runs before the patch (otherwise `error`), and `verified` means a test went from red to green without breaking others.
- **Detectability**: Silent business-logic bugs without runtime signals or static AST patterns are out of scope. The five seeded demo bugs differ:

  | Bug | Runtime signal | Static scan |
  |---|---|---|
  | BUG-01 `/products` | **None**: the route returns 200 (a code smell, not a failure) | `raw_dict_subscript` rule (written for this pattern) |
  | BUG-02 `/orders` | `AttributeError` (categorized `null_handling`) | none |
  | BUG-03 `/orders/{id}` | `AttributeError` (`null_handling`) | none |
  | BUG-04 `/report` | **None**: silent off-by-one | `off_by_one` rule |
  | BUG-05 `/health-check` | `ReadTimeout` (needs internet; offline it is a `ConnectError`) | `missing_timeout` rule |

- **Isolation levels**: every verification report, `REPORT.md`, and the dashboard show one of:
  - `container`: pytest runs in a hardened Docker container (`--network none`, read-only root, all capabilities dropped, non-root, resource limits). It is the default whenever Docker is usable. Only the throwaway sandbox copy is mounted (read-write at `/work`); the container runs as your non-root uid. CI's `docker-runner` job builds the runner image and runs the container tests (`pytest -m docker`: no network, no writes outside `/work` and `/tmp`, timeout cleanup, the demo fix verified in a container); they are skipped on machines without Docker or without the image.
  - `process-only`: only with `ALLOW_UNSAFE_SUBPROCESS_RUNNER=1`. It uses a temp-directory copy, a scrubbed environment, a timeout and rlimits, with the copy's code and test-config files made read-only during each run. On macOS, writes outside the copy and a private temp dir are also blocked with `sandbox-exec` when it works; each report says whether that applied. **It is not a security boundary**: patched code can read anything your user can, can use the network, and on other platforms can write anywhere your user can.
  - If neither is available, verification refuses (`error`).
  - The patch policy (AST denylist, dotted-name allowlist, dynamic-access rules) is an early filter, **not a boundary**; Python is too dynamic for static checks to be complete.
- **API surface**: `/health` is public but only returns status booleans and warning codes. Details are at `/diagnostics` (needs `X-API-Key`). `/docs`, `/redoc` and `/openapi.json` are off unless `DEBUG_DOCS=1`, and even then need the key.

---

## Resolution Verification & Isolation

### Verification Status Definitions
- **`verified`**: At least one test went red → green (either a generated regression test that failed pre-patch, or an existing test that failed pre-patch), **zero** previously passing tests failed, and at least one test actually ran both before and after the patch.
- **`unverified`**: The patch applied cleanly, passed static checks, and broke no existing tests, but there is no red → green test evidence.
- **`failed`**: The patch caused new test failures, timed out, failed its own validated regression test, or the post-patch run was invalid (0 tests, a collection error, or a crashed runner).
- **`rejected`**: The patch failed static safety or scope validation (syntax error, non-target edits, signature change, diff size cap, AST denylist, or the dotted-name / dynamic-access policy).
- **`stale`**: The target function source changed since diagnosis.
- **`error`**: Verification could not produce evidence: no runner (refused), a failed environment preflight, an invalid baseline run (0 tests collected, a collection error, or a crashed runner), or an unexpected infrastructure error.

### Isolation Limits
`DockerRunner` (`isolation: container`) is the default. `SubprocessRunner` (`isolation: process-only`) must be enabled explicitly with `ALLOW_UNSAFE_SUBPROCESS_RUNNER=1`. It provides a temporary directory copy, scrubbed environment variables, a wall-clock timeout with process-group termination, `resource.setrlimit` caps, read-only code files during the run and, where available (macOS `sandbox-exec`), write confinement. It is **not** a security boundary against deliberately hostile code.

### Crash safety
A detected incident is stored (`PENDING`) before it is queued and before the event-log position is saved. On restart, runs that never finished are marked `interrupted` and every `PENDING` incident is processed again; a diagnosis saved before the crash is reused, so a restart neither loses incidents nor pays for the same LLM call twice.

---

## Running the Service

### Incident State Machine

```text
                    ┌──────────────────┐
        ┌──────────►│     PENDING      ├──────────┐
        │           └────────┬─────────┘          │
        │                    │                    ▼
   (rerun)          (verified patch)        (no patch / unverified /
        │                    │               budget exceeded / error)
        │                    ▼                    │
┌───────┴─────────┐ ┌────────┴─────────┐          │
│ NEEDS_ATTENTION │ │ PENDING_APPROVAL │◄─────────┘ (optional)
└───────┬─────────┘ └───┬──────────┬───┘
        │               │          │
        │          (approve)    (reject)
        │               │          │
        │               ▼          ▼
        │           ┌────────┐ ┌──────────┐
        └──────────►│        │ │ REJECTED │
                    │APPROVED│ └──────────┘
                    └───┬────┘
                    (merged)
                        │
                        ▼
                    ┌──────────┐
                    │ RESOLVED │
                    └──────────┘
```

Not shown above: `APPROVED → FIX_FAILED` (the same exception signature recurs after approval), `PENDING → FAILED` (pipeline error), and `NEEDS_ATTENTION → REJECTED`.

### Start End-to-End
See [Quick Start](#quick-start): four terminals, how to trigger each bug, and how to apply a proposal.

---

## Delivery & Review Dashboard (Read-Only Repo Policy)

**The service never writes to your repository.** It only reads your source files, verifies fixes in an isolated temporary copy (see isolation levels above), and writes reviewable proposal bundles to `proposals/<incident8>/` (`fix.patch`, `REPORT.md`, `meta.json`, and optional `regression_test.py`). You apply accepted patches yourself.

### Applying or Undoing a Proposal
From your repository root:
```zsh
git apply --check proposals/<id>/fix.patch
git apply proposals/<id>/fix.patch
```
To undo:
```zsh
git apply -R proposals/<id>/fix.patch
```

### Discord Alerts & Dry Run
- Set `DISCORD_WEBHOOK_URL` in `.env` to receive alerts for `ready_for_review`, `needs_attention`, and `review_outcome` (with `allowed_mentions: {"parse": []}`).
- Set `DRY_RUN_DELIVERY=1` to write JSON alert previews to `delivery_preview/` without making network calls.

### Launch the Streamlit Dashboard
```zsh
source .venv/bin/activate
streamlit run dashboard/app.py     # http://localhost:8501; reads SERVICE_API_KEY from .env
```


---

## Future Scope

- Multi-application support for larger ecosystems  
- Kubernetes-native deployment for scalability  
- Advanced anomaly detection using deep learning models  
- Support for multiple frameworks beyond FastAPI and Flask  
- Autonomous patch deployment with configurable trust levels  
- Improved Knowledge Store retrieval using semantic embeddings  

---

## Conclusion

Semantic AI for Autonomous Web Healing aims to bridge the gap between traditional monitoring tools and intelligent autonomous debugging systems. By combining observability, anomaly detection, semantic reasoning, and automated patch validation, the system reduces debugging time and improves developer productivity.

With its lightweight, self-hostable design and human-in-the-loop safety mechanism, it makes advanced AI-powered software maintenance accessible to students, solo developers, and small teams, offering a practical step toward the future of self-healing software systems.
