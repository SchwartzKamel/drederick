# Spec — SMB null-session RPC user-enum (GAP-061 / code `gap-042` follow-up)

> wgm fleet STRETCH slice (separate swarm, lower cap). `SmbNullSessionTool`
> (`Recon/Ad/SmbNullSessionTool.cs`) ships SMB2 negotiate + share enumeration in
> production, but **LSARPC/SAMR user enumeration** is stubbed — the production
> backend reports `rpc_unsupported` and real user-enum only works via injected test
> stubs (`SmbNullSessionTool.cs:537` `TODO(GAP-042 follow-up)`). NOTE: this is the
> *code's* gap-042; SCOREBOARD GAP-042 (pfx/cert) is unrelated and already resolved.

## Magic moment
Against an anonymous-friendly SMB host, drederick's null-session tool returns an
actual **user list** (SAMR `EnumDomainUsers` + LSARPC SID-lookup) instead of
`rpc_unsupported` — turning a "shares only" result into AD recon that seeds spraying.

## Problem
The two heavy backends are injectable seams (`ISmbNullSessionBackend`,
`IAnonLdapBackend`). The production `ISmbNullSessionBackend` does SMB2
negotiate + `ListShares` only; its DCERPC surface for LSARPC/SAMR is unimplemented,
so it returns `rpc_unsupported`. The csproj already carries SMBLibrary +
Novell.Directory.Ldap package references — no dependency wiring needed.

## Scope of THIS slice (smallest end-to-end)
1. **Implement SAMR `EnumDomainUsers`** (+ LSARPC SID→name lookup) behind the
   existing `ISmbNullSessionBackend` seam so the production backend yields users
   rather than `rpc_unsupported`. Stay **anonymous-only**; reject any credentialed
   path (the tool is null-session by design). `_scope.Require(target)` must run
   before any socket I/O.
2. **Tests** — `tests/Drederick.Tests/Recon/Ad/` : inject a backend returning a
   canned SAMR/LSARPC payload and assert the tool emits one
   `smb-null-session.user_found` per user (recording RID / SAMR / LDAP origin), with
   **digest-only** audit (no plaintext credentials — the tool is anonymous anyway).

## Demo path (must pass before ship)
With an injected backend returning a fixed set of domain users, the tool surfaces
each as `smb-null-session.user_found` with its origin tag, and the aggregate
`smb-null-session.finish` counts match. A backend reporting `rpc_unsupported` still
degrades gracefully (shares-only, no crash).

## Acceptance criteria
- [ ] `dotnet build Drederick.slnx` exits 0.
- [ ] `dotnet test ...Drederick.Tests --filter SmbNullSession` exits 0.
- [ ] Full `dotnet test` shows no NEW failures beyond the 4 flaky baselines.

## Explicit non-goals (follow-ups)
- A hand-rolled NDR layer if SMBLibrary's DCERPC is insufficient — if blocked,
  implement the seam-level enumerator + tests and record the backend limitation as a
  follow-up (partial-better-than-nothing, per the original GAP-042 brief).
- Credentialed SMB enumeration (a different tool).

## Constitution alignment
- `@invariant-id:scope-in-every-tool` — `_scope.Require(target)` before any network
  I/O in the backend/tool path; the parsing of RPC responses is the analyzer surface.
- Plaintext discipline: digest-only audit.
- House style marker: `// --- htb-smb-rpc-userenum --- (GAP-061)`.
