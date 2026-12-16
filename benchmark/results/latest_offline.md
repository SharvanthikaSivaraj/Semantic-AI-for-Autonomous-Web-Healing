### Benchmark Results (harness validation: golden fixes, no LLM)

> **Harness validation (golden fixes), not model quality.** Every patch here is the hand-written golden fix; no LLM was called, so verifier FP/FN rates are not measured.

| Case | Category | In Scope | Detected | Located | Verdict | Oracle Pass | Time (s) |
|---|---|---|---|---|---|---|---|
| `err_01` | validation | True | True | True | `verified` | True | 0.98 |
| `err_02` | validation | True | True | True | `verified` | True | 0.93 |
| `neg_01` | none | False | False | False | `none` | True | 0.02 |
| `neg_02` | none | False | False | False | `none` | True | 0.02 |
| `null_01` | null_handling | True | True | True | `verified` | True | 0.96 |
| `null_02` | null_handling | True | True | True | `verified` | True | 0.96 |
| `null_03` | null_handling | True | True | True | `verified` | True | 0.97 |
| `null_04` | null_handling | True | True | True | `verified` | True | 0.96 |
| `obo_01` | off_by_one | True | True | True | `verified` | True | 0.83 |
| `obo_02` | off_by_one | True | True | True | `verified` | True | 0.83 |
| `obo_03` | off_by_one | True | True | True | `verified` | True | 0.83 |
| `oos_01` | unknown | False | False | False | `none` | False | 0.00 |
| `oos_02` | unknown | False | False | False | `none` | False | 0.00 |
| `state_01` | unknown | True | True | True | `verified` | True | 0.96 |
| `state_02` | unknown | True | True | True | `verified` | True | 0.97 |
| `to_01` | timeout | True | True | True | `verified` | True | 0.92 |
| `to_02` | timeout | True | True | True | `verified` | True | 0.92 |
| `to_03` | timeout | True | True | True | `verified` | True | 0.93 |
| `val_01` | validation | True | True | True | `verified` | True | 0.96 |
| `val_02` | validation | True | True | True | `verified` | True | 0.96 |
| `val_03` | validation | True | True | True | `verified` | True | 0.96 |
| `val_04` | validation | True | True | True | `verified` | True | 0.96 |

**Aggregate Summary:**
- In-scope detected: **18/18** | Located: **18/18**
- Verified: **18/18** | Oracle pass: **18/18**
- Verifier FP/FN rates: **n/a** (golden fixes only)
- False incidents on negative controls: **0** | Out-of-scope correct decline rate: **100.0%**
- Median time: **0.96s** | Total LLM calls: **0**
