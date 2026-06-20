# wgm loop memories — drederick

Durable lessons for a fresh-context iteration. Keep lean.

## Build / validate
- Build: `dotnet build Drederick.slnx -c Debug`
- Test (core): `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj -c Debug`
- Fast inner loop: add `--no-build --filter "FullyQualifiedName~<ClassName>"`.

## Baseline test noise (NOT regressions — environment/timing flaky on this box)
Confirmed failing on a clean checkout before any change; count varies run-to-run:
- `DoctorHtbToolsTests.Detect_Seclists_FindsDirectoryUnderHome` (real /usr/share/seclists installed)
- `DoctorHtbToolsTests.Install_WithAssumeYes_RunsAptPrimariesForNewTools` (apt env)
- `Ops.FlagSubmission.HtbFlagClientTests.RateLimit_Honored_BetweenSubmissions` (timing)
- `PipelineSmokeTests.Full_pipeline_smoke_writes_reports_db_memory_and_audit` (services count 2 vs 3)
Gate on "no NEW failures beyond this set", not "all green".

## House conventions
- Feature code is fenced with `// --- htb-<feature> --- (GAP-NNN)` ... `// --- end ... ---`.
- Commits: Conventional Commits with the gap id, e.g. `feat(recon): ... (GAP-058)`.
- Invariant `@invariant-id:scope-in-every-tool`: any network-touching method calls
  `_scope.Require(target)` first. A pure analyzer over an already-collected HostFinding
  (like ReachabilityAssessment) touches no network, so it needs no scope check.
- Per-host findings live on `Drederick.Recon.HostFinding`; reports read it
  (`MarkdownReport`, `SqliteReport`, `ManualCommandsCheatsheet`).

## This slice (GAP-058) — DONE
`ReachabilityAssessment.Assess(HostFinding)` → {Reachable | ReachableNoOpenPorts | Unreachable};
wired into MarkdownReport's zero-ports branch. Follow-ups F1–F4 in IMPLEMENTATION_PLAN.md.
- F1: retry/backoff on Unreachable in the scan orchestration (needs fake-scanner harness).
- F2: surface verdict in SqliteReport + autopilot "do-not-finalize" gate (so it ACTS, not just reports).
- F3: GAP-059 FreePBX fingerprint→CVE corpus (mirror PterodactylSignature + PterodactylCveCorpus).
- F4: GAP-060 FreePBX sysadmin incron privesc detector (PostEx; .CONTENTS magic + sanitizer bypass).

## Slice B — Jeopardy category extensions — DONE (2026-06-20)
Added `hw`/`hardware`/`iot` → `HwFragment` (binwalk, strings, DROM/ESP32/ARM firmware workflow),
`osint` → `OsintFragment` (sherlock, exiftool, crt.sh, git-log sweep),
`re`/`reverse engineering`/`reversing` → alias for `RevFragment`.
`cryptography` → alias for `CryptoFragment`. `forensic` → alias for `ForensicsFragment`.
Tests: 24 prompt tests pass (was 10). No new failures vs baseline.
Source: arenas/htb/challenges/espresso (hw) + spookypass (rev/re) usage patterns.

## Slice C — blinded safe-linking fix — DONE (2026-06-20)
Fixed `arenas/htb/challenges/blinded/exploit.py` Phase D:
- Added `MANGLING_KEY = TCACHE_ENTRIES0 >> 12` + `LIBC_UNSORTED_BIN_MANGLED = LIBC_UNSORTED_BIN ^ MANGLING_KEY`
- Phase D writes mangled value not raw address (R1 root cause: glibc 2.32+ safe-linking XOR)
- Budget unchanged: 296 / 4096 bytes, 28 lines.
- findings.db created with R1/R2 analysis notes. No flag yet (R2 needed against live target).

## Slice D — open_secret scaffolding — DONE (2026-06-20)
Created `arenas/htb/challenges/open_secret/findings.db` with schema + investigation plan note.
Challenge files not yet downloaded; directory was empty.
