# .wgm/memories.md — durable lessons for the fleet (keep lean, ~2000-token budget)

- **Baseline-flaky tests (fail on `main`, NOT your fault):** Doctor seclists-detect,
  Doctor apt-install, HtbFlagClient rate-limit timing, PipelineSmoke services-count.
  See `.wgm/baseline-failures.txt`. Gate on `--filter` green + no NEW full-suite
  failures beyond these four. Do **not** "fix" them.
- **Build/test:** `dotnet build Drederick.slnx`; `dotnet test
  tests/Drederick.Tests/Drederick.Tests.csproj [--filter <Name>]`. .NET 10 SDK.
- **Search before you build:** every slice mirrors an existing in-repo pattern —
  059→`Recon/Cms/PterodactylSignature.cs`+`PterodactylCveCorpus.cs`;
  060→`Exploit/PostEx/SudoGtfoBinsTool.cs`; 030-P2→the stubbed
  `PhishingDelivery.SendViaSmtpRelayAsync`; 042→the `ISmbNullSessionBackend` seam in
  `Recon/Ad/SmbNullSessionTool.cs`. Read the template first.
- **Invariant `@invariant-id:scope-in-every-tool`:** net-touching methods call
  `_scope.Require(target)` BEFORE any I/O; pure analyzers/parsers (059 signature/corpus)
  are exempt. 030-P2 already has the scope call — keep it.
- **Stay in your lane:** disjoint dirs (059→Recon/Cms, 060→Exploit/PostEx,
  030-P2→Exploit/Phishing, 042→Recon/Ad). Editing another slice's files breaks the merge.
- **Plaintext discipline:** digest-only audit; never log/persist passwords, hashes,
  keys, ticket bytes, or email bodies.
