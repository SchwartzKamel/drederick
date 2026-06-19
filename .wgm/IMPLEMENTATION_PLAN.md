# IMPLEMENTATION_PLAN — Drederick learnings build

Shared state for the wgm loop. One task per iteration. A task is `done` only if
its validation command exited 0.

- **Track:** Standard · **Loop:** Ralph-lite (in-session)
- **Backpressure:** `dotnet build Drederick.slnx` + `dotnet test tests/Drederick.Tests`
- **Baseline (pre-change):** build = green (0 err / 56 warn); tests = green (recorded in Preflight)
- **Spec:** `.wgm/specs/reachability-gate.md`
- **Scenario (holdout):** `.wgm/scenarios/dead-host-flagged.yaml`

## Slice A — Reachability Gate (GAP-058, Critical) — THIS BUILD

| # | Task | Files / areas | Validation | Acceptance | Status |
|---|------|---------------|------------|------------|--------|
| A1 | Pure classifier `ReachabilityAssessment` + `ReachabilityVerdict` enum + reason/signals | NEW `src/Drederick/Recon/ReachabilityAssessment.cs` | `dotnet build Drederick.slnx` exits 0 | Compiles; `Assess(HostFinding)` returns a verdict; no network/IO | done |
| A2 | Unit tests for the classifier (3 verdict cases + edge cases) | NEW `tests/Drederick.Tests/Recon/ReachabilityAssessmentTests.cs` | `dotnet test ...Drederick.Tests --filter Reachability` exits 0 | Dead→Unreachable, ports→Reachable, http-only→ReachableNoOpenPorts | done |
| A3 | Wire verdict into `MarkdownReport` zero-ports branch | `src/Drederick/Reporting/MarkdownReport.cs` | `dotnet build` exits 0 | Unreachable→`RECON INCOMPLETE` block; ReachableNoOpenPorts→soft note; Reachable→table unchanged | done |
| A4 | Report-rendering tests (sentinel present/absent per verdict) | append to A2 test file | `dotnet test ...Drederick.Tests` exits 0 | Dead-host report has `RECON INCOMPLETE` and lacks `_no open TCP ports observed_`; port host renders table | done |
| A5 | **Demo-validation**: full `dotnet test` green + spec demo path asserted | whole `Drederick.Tests` | `dotnet test tests/Drederick.Tests` exits 0 | All tests pass; no regressions | done |

## Follow-ups (planned, NOT this slice — a fresh agent can pick these up)

| # | Task | Notes | Status |
|---|------|-------|--------|
| F1 | Retry + exponential backoff on `Unreachable` in the scan orchestration | Needs a fake-scanner harness or live host to validate; gate finalize on verdict | pending |
| F2 | Surface verdict in `SqliteReport` + autopilot "do-not-finalize" gate | Makes the verdict queryable from Datasette; blocks ringing the bell on Unreachable | pending |
| F3 | GAP-059 FreePBX fingerprint→CVE corpus | Mirror `PterodactylSignature.cs` + `PterodactylCveCorpus.cs`; CVE-2025-57819 + CVE-2025-61678 | pending |
| F4 | GAP-060 FreePBX `sysadmin` incron privesc detector | Post-foothold check under `PostEx`; `.CONTENTS` magic + sanitizer-bypass encoding | pending |

## Notes / decisions
- Artifact safety: root has `AGENTS.md` → wgm artifacts live under `.wgm/` (never clobber house files).
- Classifier kept pure so F1/F2 can consume it without rework.
- `report.md`/`report.json` from the connected run are intentionally preserved upstream as a bug signal; this slice changes drederick's *code*, not that archive.
