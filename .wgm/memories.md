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
