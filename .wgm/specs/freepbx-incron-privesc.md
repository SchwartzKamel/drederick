# Spec — FreePBX `sysadmin` incron privesc detector (GAP-060)

> wgm fleet slice. Source learning: HTB `connected` (2026-06-18). Root was a
> mundane FreePBX feature, not a kernel CVE. See `HTB-drederick SCOREBOARD.md` GAP-060.

## Magic moment
After an `asterisk` foothold, drederick checks for the FreePBX `sysadmin` incron
privesc, finds the writable spool + the root incron hook, and stages the one-line
`.CONTENTS` payload that turns `/bin/bash` SUID — surfacing a deterministic
root path the operator can take with `bash -p`.

## Problem
Root incron (`/etc/incron.d/sysadmin`) watches the **asterisk-writable**
`/var/spool/asterisk/incron` and runs `sysadmin_manager` as root, ending in
`system("$hookfile $params")`. The `.CONTENTS` magic sources `$params` from the
file body. The sanitizer blocks `` ` ' " $ > < & ; `` but **allows `\|`, space,
`/`**. Dropping `core.logrotate.CONTENTS` = `\| chmod u+s /bin/bash` (a stock,
GPG-signed hook name so the signature check passes) yields SUID bash. Drederick
has no detector for this.

## Scope of THIS slice (smallest end-to-end)
1. **`FreePbxIncronPrivescTool`** (NEW, `Exploit/PostEx/FreePbxIncronPrivescTool.cs`) —
   post-foothold (as `asterisk`). Mirror the enum→parse→candidate→opt-exec shape of
   `SudoGtfoBinsTool` (GAP-040). Inject an **`IFsProbe` seam** (list/stat/writable
   checks) so tests run without a live box.
   - Detect: `/var/spool/asterisk/**` writable by the current user **AND** a root
     incron table referencing `sysadmin_manager`.
   - When both hold, produce a `PrivescCandidate` describing the drop.
2. **Payload staging** — generate `core.logrotate.CONTENTS` = `\| chmod u+s /bin/bash`
   and the drop path under the watched spool dir. **Encode the sanitizer bypass**:
   the payload must use only allowed metacharacters (`\|`, space, `/`) — assert this.
   Auto-exec (actually writing the file) is gated behind `RunPermissions.AllowExecPocs`.
3. **Tests** — `tests/Drederick.Tests/Exploit/PostEx/FreePbxIncronPrivescTests.cs`.

## Demo path (must pass before ship)
With a stubbed `IFsProbe` reporting writable spool + a root `sysadmin_manager`
incron entry, assert:
- a `PrivescCandidate` is returned with payload `\| chmod u+s /bin/bash` and the
  `core.logrotate.CONTENTS` drop path;
- the payload contains **none** of `` ` ' " $ > < & ; `` (sanitizer-safe);
- removing either precondition (spool not writable, or no `sysadmin_manager`
  incron) → **no** candidate.

## Acceptance criteria
- [ ] `dotnet build Drederick.slnx` exits 0.
- [ ] `dotnet test ...Drederick.Tests --filter Incron` exits 0.
- [ ] Full `dotnet test` shows no NEW failures beyond the 4 flaky baselines.

## Explicit non-goals (follow-ups)
- Running the exploit against a live host / SSH session orchestration.
- Generalizing to other incron-based privescs — FreePBX `sysadmin` only.

## Constitution alignment
- `@invariant-id:scope-in-every-tool` — if the tool performs any network/SSH I/O it
  must `_scope.Require(target)` first; the file-probe seam over a local foothold is
  the analyzer surface. Keep the detector deterministic over the `IFsProbe` view.
- Plaintext discipline: digest-only audit; never log payload-captured secrets.
- House style marker: `// --- htb-freepbx-incron-privesc --- (GAP-060)`.
