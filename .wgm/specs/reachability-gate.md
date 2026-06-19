# Spec — Reachability Gate (GAP-058)

> wgm build slice. Source learning: HTB `connected` (2026-06-18). Drederick's
> R1 ran two nmap passes (`returncode=0`) against an **unreachable** host and
> serialized `_no open TCP ports observed_` as ground truth — ringing the bell
> on a live box. A false "no services" is worse than a crash: it looks like a
> finished fight. See `HTB-drederick: machines/connected/drederick_r1/DREDERICK_GAPS.md` §0.

## Magic moment
The autopilot scans a box that was slow to boot or dropped probes. Instead of a
confident, wrong "no services — fight over," drederick **loudly flags the result
as a reachability artifact**: zero liveness signal on an Easy box is almost never
"no services." The champ never again rings the bell on a live target.

## Problem
`MarkdownReport` (and the recon finalize path) treats `OpenPorts.Count == 0` as a
terminal, authoritative fact and renders `_no open TCP ports observed_`. There is
no distinction between:
- **Reachable, has services** (ports found) — normal.
- **Reachable, no TCP services in range** (host answered HTTP / a service probe,
  but the scanned port set was empty) — rare but legitimate.
- **No liveness signal at all** (0 ports, no HTTP, no service responses, no
  discovery hit) — almost always the host was down / probes dropped. This is the
  `connected` case and must be flagged, not finalized.

## Scope of THIS slice (smallest end-to-end)
1. **Pure classifier** `Drederick.Recon.ReachabilityAssessment` — given a
   `HostFinding`, return a `ReachabilityVerdict` (`Reachable` /
   `ReachableNoOpenPorts` / `Unreachable`) plus a human reason and the liveness
   signals it counted. No network, no scope (read-only over collected findings).
2. **Report integration** — `MarkdownReport.Write` consults the verdict when
   `OpenPorts.Count == 0`:
   - `Unreachable` → a loud **⚠ RECON INCOMPLETE** block (do-not-finalize, re-probe).
   - `ReachableNoOpenPorts` → softer "host responded on other signals; verify
     scan coverage" note.
   - (`Reachable` never hits the zero-ports branch.)
3. **Tests** — `tests/Drederick.Tests/Recon/ReachabilityAssessmentTests.cs`
   proving the classifier verdicts and the report rendering for each case.

## Demo path (must pass before ship)
Construct the three `HostFinding` shapes in a test and assert:
- dead host (0/0 ports, no http, no services) → `Unreachable`; report contains
  the sentinel `RECON INCOMPLETE` and does **NOT** contain
  `_no open TCP ports observed_`.
- live host with open ports → `Reachable`; report renders the port table (existing
  behavior unchanged).
- host with a successful HTTP response but 0 scanned ports → `ReachableNoOpenPorts`;
  report renders the softer note.

## Acceptance criteria
- [ ] `dotnet build Drederick.slnx` exits 0 (no new errors).
- [ ] `dotnet test tests/Drederick.Tests` exits 0 (new tests pass, nothing regressed).
- [ ] The classifier is a pure function (deterministic, no I/O), so it is trivially
      reusable by a future retry-gate and the autopilot finalize check.

## Explicit non-goals (follow-ups, not this slice)
- Retry/exponential-backoff orchestration in the scan pipeline (needs a live host
  or a fake-scanner harness to validate).
- Surfacing the verdict in `SqliteReport` / an autopilot "do not finalize" gate.
- GAP-059 (FreePBX fingerprint→CVE corpus) and GAP-060 (incron privesc detector).

## Constitution alignment
- `@invariant-id:scope-in-every-tool` — N/A: classifier touches no network; it reads
  an already-collected `HostFinding`. No `_scope.Require` needed.
- `@invariant-id:thread-safety` — classifier is stateless/static; no shared mutable state.
- House style: GAP-tagged feature markers `// --- htb-reachability-gate --- (GAP-058)`.
