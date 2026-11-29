# DESKTOP-04 evidence — denial experience

- Date: 2026-11-29 · Author: Claude (workstream C agent) · Review: none yet
- State: **LOCALLY_TESTED + Windows/Linux CI**. Not reviewed.
- Acceptance: *hash unchanged after denial and offline open.*

## Implementation
- The viewer never opens the container for writing: it only `stat`s/canonicalizes the path (`path.rs`) and passes it to the helper (`helper.rs`). Every helper problem (exit ≠ 0, timeout, oversized or malformed output, unknown decision) becomes deny `DEPENDENCY_UNAVAILABLE`.
- UI: bundled original cat SVG (`src/assets/cat.svg`, no network), fixed copy per reason code (`src/reasons.ts`); the helper's free-text `message` is never rendered; `role="alert"`, focus moved to the heading, "The file was not changed." (vitest `views.test.ts`).

## Tests (`src-tauri/tests/denied_open.rs`) — SHA-256, size, mtime and read-only flag compared before/after
| Case | Result |
|---|---|
| helper denies `ACCESS_DENIED`, `DEVICE_UNAPPROVED`, `POLICY_EXPIRED`, `AUTH_REQUIRED`, `QUARANTINED`, `DEPENDENCY_UNAVAILABLE` | deny with that code, file unchanged |
| helper exit 2, malformed JSON, 4 MiB output, 30 s hang (timeout) | deny `DEPENDENCY_UNAVAILABLE`, file unchanged |
| **offline**: no helper installed, helper binary missing, helper reports backend unreachable | deny `DEPENDENCY_UNAVAILABLE`, file unchanged |
| read-only container, allow then deny | unchanged, still read-only |
| wrong-extension file | `INVALID_PATH`, helper never run, unchanged |
| allowed open | plaintext in memory only, no file written next to the container |

Excerpt (macOS, `cargo test --test denied_open -- --nocapture`):
```
offline (no helper installed): deny DEPENDENCY_UNAVAILABLE; sha256 unchanged 1fbebc68…aefa2
offline (helper binary missing): deny DEPENDENCY_UNAVAILABLE; sha256 unchanged 1fbebc68…aefa2
offline (backend unreachable): deny DEPENDENCY_UNAVAILABLE; sha256 unchanged 1fbebc68…aefa2
MODE:deny:ACCESS_DENIED: deny ACCESS_DENIED; sha256 unchanged 39bc5eda…95c6
test result: ok. 6 passed; 0 failed
```
Windows CI: `denied_open` `6 passed`. The real-app Windows run also compares the container hash before/after an allowed session (`scripts/forensic-session.sh`).

## Limits
"Offline" is simulated at the helper boundary; the real helper's network behaviour is workstream B's. The helper itself must also never write the file (SHARED-CONTRACTS §8); only the test double is checked here.
