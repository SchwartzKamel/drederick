# IMPLEMENTATION_PLAN — Drederick GAP fleet (true-Ralph swarm)

Shared state for the wgm swarm. **This repo is worked by a FLEET of parallel
streams**, one per slice, each in its own git worktree + branch. A task is `done`
only if its validation command exited **0**.

- **Track:** Full · **Loop:** Ralph-full swarm (`scripts/swarm.sh`)
- **Backpressure:** `dotnet build Drederick.slnx` + `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj`
- **Per-slice fast gate:** `dotnet test ... --filter <Name>` (named in each slice)

## ‼️ SWARM DISCIPLINE — read this first (every stream)

You are **ONE** stream. Your slice is named in the `User request / scope:` line of
your prompt. **Work ONLY the tasks under your slice's section below. Do NOT create,
edit, or rename files outside your slice's declared file footprint.** The other
slices are being built in parallel by sibling streams in other worktrees — touching
their files will cause a merge collision. If your slice's must-have tasks are all
`done`, write the Ship/Handoff summary and stop (create the loop's stop sentinel).

**House style (mandatory):**
- GAP-tagged feature marker comment on new code: `// --- htb-<feature> --- (GAP-0NN)`.
- Conventional commit with the gap id, e.g. `feat(recon): … (GAP-059)`.
- `@invariant-id:scope-in-every-tool` — **any net-touching method must call
  `_scope.Require(target)` BEFORE any I/O.** Pure analyzers/parsers are exempt.
- Plaintext discipline: never log/persist passwords, hashes, keys, ticket bytes —
  digest-only audit.

**⚠️ Baseline-flaky tests — DO NOT chase these (they fail on `main`, pre-existing):**
- `DoctorHtbToolsTests.Detect_Seclists_FindsDirectoryUnderHome`
- `DoctorHtbToolsTests.Install_WithAssumeYes_RunsAptPrimariesForNewTools`
- `Ops.FlagSubmission.HtbFlagClientTests.RateLimit_Honored_BetweenSubmissions`
- `PipelineSmokeTests.Full_pipeline_smoke_writes_reports_db_memory_and_audit`

Gate your slice on **`--filter`'d tests passing + no NEW full-suite failures
beyond these four.** Prefer the `--filter` gate during iteration (faster).

---

## Slice 059 — FreePBX fingerprint → CVE chain (GAP-059, High)

**Spec:** `.wgm/specs/freepbx-cve-chain.md` · **Scenario:** `.wgm/scenarios/freepbx-cve-chain.yaml`
**File footprint (yours only):** `src/Drederick/Recon/Cms/FreePbxSignature.cs` (NEW),
`src/Drederick/Recon/Cms/FreePbxCveCorpus.cs` (NEW), the signature-registration list
in `src/Drederick/Recon/CmsFingerprintTool.cs` (one line, ~575–580), and
`tests/Drederick.Tests/Recon/Cms/FreePbxSignatureTests.cs` (NEW).
**Template to mirror:** `Recon/Cms/PterodactylSignature.cs` + `PterodactylCveCorpus.cs` (GAP-052).
**Fast gate:** `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj --filter FreePbx`

| # | Task | Validation | Acceptance | Status |
|---|------|------------|------------|--------|
| 59-1 | `FreePbxSignature` static class (mirror `PterodactylSignature`): multi-signal detect — `/admin` redirect, `framework.css`/`fwconsole` markers, `FreePBX`/`Sangoma` HTML title, version from admin footer; `Vendor="sangoma" Product="freepbx"`, CPE `cpe:2.3:a:sangoma:freepbx:{version}:*:*:*:*:*:*:*`; expose `EntryName`, `BuildEntry()`, `Detect(html, headers)`. Pure, no network. | `dotnet build Drederick.slnx` exits 0 | Compiles; two-signal rule pushes confidence past threshold; version parsed from `16.0.40.7`-shape footer | pending |
| 59-2 | Register the signature in `CmsFingerprintTool` signature list (mirror the `(EntryName, BuildEntry)` tuple block ~line 576) | `dotnet build` exits 0 | FreePBX entry augments the embedded corpus like Pterodactyl does | pending |
| 59-3 | `FreePbxCveCorpus` (mirror `PterodactylCveCorpus`): map FreePBX version → **CVE-2025-57819** (unauth admin auth-bypass, CVSS 9.8, CISA KEV) → **CVE-2025-61678** (Endpoint Manager arbitrary file upload via `fwbrand`); emit chain metadata so a detected FreePBX auto-annotates these CVEs | `dotnet build` exits 0 | Detecting FreePBX yields the two-CVE chain in the fingerprint→CVE annotation | pending |
| 59-4 | Unit tests: a captured FreePBX `/admin` HTML/header fixture → fingerprint(vendor/product/version/cpe) + the 57819→61678 chain; a non-FreePBX page → no match | `dotnet test ... --filter FreePbx` exits 0 | Positive + negative cases pass | pending |
| 59-5 | **Demo-validation:** full `dotnet test` — no NEW failures beyond the 4 flaky baselines | `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj` | green modulo baseline | pending |

## Slice 060 — FreePBX `sysadmin` incron privesc detector (GAP-060, High)

**Spec:** `.wgm/specs/freepbx-incron-privesc.md` · **Scenario:** `.wgm/scenarios/freepbx-incron-privesc.yaml`
**File footprint (yours only):** `src/Drederick/Exploit/PostEx/FreePbxIncronPrivescTool.cs` (NEW)
(+ a tiny corpus/result type in the same file or `PostEx/`), and
`tests/Drederick.Tests/Exploit/PostEx/FreePbxIncronPrivescTests.cs` (NEW).
**Template to mirror:** `Exploit/PostEx/SudoGtfoBinsTool.cs` (GAP-040 — enum→parse→candidate→opt-exec shape).
**Fast gate:** `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj --filter Incron`

| # | Task | Validation | Acceptance | Status |
|---|------|------------|------------|--------|
| 60-1 | `FreePbxIncronPrivescTool` (post-foothold, as `asterisk`): given a filesystem view (inject an `IFsProbe` seam so tests don't need a live box), detect **asterisk-writable `/var/spool/asterisk/**`** + a **root incron table referencing `sysadmin_manager`** (`/etc/incron.d/sysadmin`) | `dotnet build Drederick.slnx` exits 0 | Compiles; returns a `PrivescCandidate` when both conditions hold, else none | pending |
| 60-2 | Stage the `MODULE.HOOK.CONTENTS` exploit: write `core.logrotate.CONTENTS` = `\| chmod u+s /bin/bash` (body-sourced `$params`); **encode the sanitizer bypass** — blocks `` ` ' " $ > < & ; `` but **allows `\|`, space, `/`** → SUID bash → `bash -p`. Generate the payload string + the drop path; gate auto-exec behind `RunPermissions.AllowExecPocs` | `dotnet build` exits 0 | Payload string matches the documented bypass; exec path permission-gated | pending |
| 60-3 | Unit tests: writable-spool + root-`sysadmin_manager` incron → candidate with the exact payload; missing either precondition → no candidate; assert the payload uses only allowed metacharacters | `dotnet test ... --filter Incron` exits 0 | Positive + 2 negative cases pass; payload-charset assertion passes | pending |
| 60-4 | **Demo-validation:** full `dotnet test` — no NEW failures beyond the 4 flaky | `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj` | green modulo baseline | pending |

## Slice 030-P2 — SMTP-relay phishing delivery (GAP-030 Phase 2, partial→done)

**Spec:** `.wgm/specs/smtp-relay-delivery.md` · **Scenario:** `.wgm/scenarios/smtp-relay-delivery.yaml`
**File footprint (yours only):** `src/Drederick/Exploit/Phishing/PhishingDelivery.cs`
(implement the one stubbed method) + a small SMTP-send seam type if needed in
`Exploit/Phishing/`, and `tests/Drederick.Tests/Exploit/Phishing/SmtpRelayDeliveryTests.cs` (NEW).
**The seam:** `PhishingDelivery.SendViaSmtpRelayAsync(...)` currently
`throw new NotImplementedException(...)` at the end — the `_scope.Require` +
`AllowSmtpRelay` gate is already correct ABOVE it; implement only the delivery.
**Fast gate:** `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj --filter SmtpRelay`

| # | Task | Validation | Acceptance | Status |
|---|------|------------|------------|--------|
| 30-1 | Introduce an `ISmtpRelayClient` seam (interface + a default `System.Net.Mail`/raw-socket impl) so tests inject a fake SMTP sink — no real network in tests | `dotnet build Drederick.slnx` exits 0 | Compiles; default impl behind the interface | pending |
| 30-2 | Implement `SendViaSmtpRelayAsync`: keep the existing `_scope.Require(target)` + permission gate, then send via the seam (from/to/subject/body/attachment, port); return a populated `PhishingDeliveryResult`; **digest-only audit** (`phishing.deliver.smtp.sent` with recipient + sha, never body/creds); replace the `NotImplementedException` | `dotnet build` exits 0 | No `NotImplementedException` remains; happy-path returns success; relay-refused path unchanged | pending |
| 30-3 | Unit tests with a fake `ISmtpRelayClient`: with `AllowSmtpRelay` → message handed to the relay, success result, audit digest-only; without the flag → still `PermissionRefusedException` (regression guard) | `dotnet test ... --filter SmtpRelay` exits 0 | Both cases pass; no plaintext secret in audit | pending |
| 30-4 | **Demo-validation:** full `dotnet test` — no NEW failures beyond the 4 flaky | `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj` | green modulo baseline | pending |

## Slice 042 — SMB null-session RPC user-enum (GAP-061 / code `gap-042` follow-up, High) — STRETCH (separate swarm)

**Spec:** `.wgm/specs/smb-rpc-userenum.md` · **Scenario:** `.wgm/scenarios/smb-rpc-userenum.yaml`
**File footprint (yours only):** `src/Drederick/Recon/Ad/SmbNullSessionTool.cs`
(replace the `UnimplementedSmbBackend`/`rpc_unsupported` path with a real or
seam-driven SAMR/LSARPC enumerator) + `tests/Drederick.Tests/Recon/Ad/` SMB tests.
**Heavy:** SMBLibrary DCERPC for SAMR `EnumDomainUsers` / LSARPC; the csproj already
carries SMBLibrary + Novell.Directory.Ldap refs. Lower iteration cap.
**Fast gate:** `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj --filter SmbNullSession`

| # | Task | Validation | Acceptance | Status |
|---|------|------------|------------|--------|
| 42-1 | Behind the existing `ISmbNullSessionBackend` seam, implement SAMR `EnumDomainUsers` (+ LSARPC SID-lookup) so the production backend returns users instead of `rpc_unsupported`; keep anonymous-only, reject credentialed paths; `_scope.Require` before any socket I/O | `dotnet build Drederick.slnx` exits 0 | Compiles; backend yields a user list for a stubbed SAMR response | pending |
| 42-2 | Unit tests with an injected backend returning a canned SAMR/LSARPC payload → tool emits `smb-null-session.user_found` per user (RID/SAMR/LDAP origin); no plaintext creds in audit | `dotnet test ... --filter SmbNullSession` exits 0 | Users surfaced; digest-only audit | pending |
| 42-3 | **Demo-validation:** full `dotnet test` — no NEW failures beyond the 4 flaky | `dotnet test tests/Drederick.Tests/Drederick.Tests.csproj` | green modulo baseline | pending |

---

## Notes / decisions
- Artifact safety: root has `AGENTS.md` → wgm artifacts live under `.wgm/`.
- Slices are partitioned by **disjoint directories** (059→`Recon/Cms`, 060→`Exploit/PostEx`,
  030-P2→`Exploit/Phishing`, 042→`Recon/Ad`) so parallel branches merge cleanly.
- Each slice mirrors an existing in-repo pattern (cited above) — **search before you build**.
- Validation is deterministic `dotnet test` — no live service / container needed for any slice.
