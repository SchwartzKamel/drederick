# Spec — SMTP-relay phishing delivery (GAP-030 Phase 2)

> wgm fleet slice. The phishing toolbox (`Exploit/Phishing/`) shipped in Phase 1
> with the **safety gate** correct, but the actual SMTP-relay delivery was deferred:
> `PhishingDelivery.SendViaSmtpRelayAsync(...)` ends in
> `throw new NotImplementedException("SMTP relay delivery is a Phase 2 follow-up (GAP-030)")`.
> This slice finishes Phase 2 behind the existing gate.

## Magic moment
With `--allow-phishing --allow-smtp-relay`, drederick delivers a phishing email
through a target-internal SMTP relay end-to-end — the gate that was already there
now actually sends, instead of throwing.

## Problem
`SendViaSmtpRelayAsync` already does the right things up front —
`_scope.Require(target)`, `_permissions.Require(ExploitCategory.Phishing, …)`, and
the `AllowSmtpRelay` sub-gate (refuses with `PermissionRefusedException` +
`phishing.deliver.smtp.refused` audit when the flag is absent). Only the delivery
body is missing; it throws `NotImplementedException`.

## Scope of THIS slice (smallest end-to-end)
1. **`ISmtpRelayClient` seam** — an interface (`SendAsync(host, port, from, to,
   subject, body, attachmentPath, ct)`) plus a default implementation
   (`System.Net.Mail.SmtpClient` or a minimal raw-socket SMTP). The seam lets tests
   inject a fake sink — **no real network in tests**.
2. **Implement `SendViaSmtpRelayAsync`** — keep the existing scope+permission gate
   verbatim, then send via the seam and return a populated `PhishingDeliveryResult`.
   Emit a **digest-only** `phishing.deliver.smtp.sent` audit record (target,
   recipient, subject length or sha — **never** the body or any credential).
   Remove the `NotImplementedException`.
3. **Tests** — `tests/Drederick.Tests/Exploit/Phishing/SmtpRelayDeliveryTests.cs`.

## Demo path (must pass before ship)
- With `AllowSmtpRelay` set and a fake `ISmtpRelayClient`: the message is handed to
  the relay with the expected envelope; the result is success; the audit record is
  digest-only (no body/secret substring present).
- Without `AllowSmtpRelay`: still throws `PermissionRefusedException` and records
  `phishing.deliver.smtp.refused` (regression guard — the safety gate is intact).

## Acceptance criteria
- [ ] `dotnet build Drederick.slnx` exits 0.
- [ ] `dotnet test ...Drederick.Tests --filter SmtpRelay` exits 0.
- [ ] No `NotImplementedException` remains in `SendViaSmtpRelayAsync`.
- [ ] Full `dotnet test` shows no NEW failures beyond the 4 flaky baselines.

## Explicit non-goals (follow-ups)
- Open-relay discovery / MX enumeration.
- HTML/templated email bodies beyond plain text + one attachment.

## Constitution alignment
- `@invariant-id:scope-in-every-tool` — preserved: `_scope.Require(target)` already
  runs first in the method; do not remove or reorder it.
- Plaintext discipline: digest-only audit; the relay client must not log credentials.
- House style marker: `// --- htb-smtp-relay-delivery --- (GAP-030)`.
