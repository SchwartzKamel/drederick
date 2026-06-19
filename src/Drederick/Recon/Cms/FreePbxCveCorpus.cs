using Drederick.Enrichment;

namespace Drederick.Recon.Cms;

/// <summary>
/// GAP-059 (htb-freepbx-fingerprint): in-code curated CVE pack for
/// FreePBX. The NVD CPE coverage for <c>sangoma:freepbx</c> is sparse
/// (vendor advisories are typically shipped before NVD ingest), so this
/// pack is the authoritative source the operator can rely on for HTB
/// boxes even when the NVD feed has not yet been refreshed and even when
/// the on-disk <c>data/curated-cves/freepbx.json</c> override is absent.
///
/// Entries:
///   1. CVE-2025-57819 — FreePBX unauthenticated admin authentication
///      bypass (CVSS 9.8, CISA KEV) — lets an unauthenticated attacker
///      escalate to full admin without credentials.
///   2. CVE-2025-61678 — FreePBX Endpoint Manager arbitrary file upload
///      via crafted <c>fwbrand</c> parameter in the brand management
///      module.
///
/// <see cref="CveAnnotator"/> calls <see cref="AppliesTo"/> on every
/// CMS-fingerprint candidate and unions <see cref="Match"/> into the
/// curated-match output, regardless of whether the operator's curated
/// directory was populated. PoC URLs are URL-only (no inline source);
/// <see cref="Drederick.Enrichment.PocAggregator"/> fetches the bodies
/// on demand under the standard size/rate caps.
///
/// Chain metadata: 57819 → 61678 (unauth admin bypass → arbitrary file
/// upload when paired with Endpoint Manager). The chain order is
/// preserved in the pack so an exploit planner can sequence them.
/// </summary>
// --- htb-freepbx-fingerprint --- (GAP-059)
public static class FreePbxCveCorpus
{
    /// <summary>Stable count — 2 curated entries (matches GAP-059 scope).</summary>
    public const int EntryCount = 2;

    /// <summary>
    /// Returns true when the given (vendor, product) tuple should be
    /// enriched with this pack. Accepts <c>vendor="sangoma"</c> with
    /// product=<c>freepbx</c>, OR a product whose normalised form
    /// contains <c>freepbx</c>, OR vendor=<c>sangoma</c> alone.
    /// Bias: prefer false positives over false negatives.
    /// </summary>
    public static bool AppliesTo(string? vendor, string? product)
    {
        string v = (vendor ?? string.Empty).Trim().ToLowerInvariant();
        string p = (product ?? string.Empty).Trim().ToLowerInvariant();
        if (v == "sangoma" && p == "freepbx") return true;
        if (v == "sangoma") return true;
        if (p.Contains("freepbx", StringComparison.Ordinal)) return true;
        if (p == "freepbx") return true;
        return false;
    }

    /// <summary>
    /// Match the curated pack against an optional version. When
    /// <paramref name="version"/> is null/empty, all entries are returned
    /// — the curated pack errs toward false positives so the operator
    /// can review marginally-applicable advisories rather than miss them.
    /// The entries are ordered to preserve the exploit chain sequence:
    /// CVE-2025-57819 (unauth admin bypass) → CVE-2025-61678 (file upload).
    /// </summary>
    public static IReadOnlyList<CuratedCveMatch> Match(string? version)
    {
        var output = new List<CuratedCveMatch>(EntryCount);
        foreach (var e in BuiltinEntries())
        {
            if (!VersionInRange(e.VersionRange, version)) continue;
            output.Add(new CuratedCveMatch(
                e.CveId, e.GhsaId, e.Cvss, e.Severity, e.Summary, e.RefUrls));
        }
        return output;
    }

    /// <summary>
    /// The raw curated entries — exposed for tests and for callers that
    /// want to feed the pack into <see cref="CuratedCveCorpus"/>.
    /// </summary>
    public static IReadOnlyList<CuratedCveEntry> BuiltinEntries() => Entries;

    private static readonly IReadOnlyList<CuratedCveEntry> Entries = new List<CuratedCveEntry>
    {
        new()
        {
            CpePattern = "cpe:2.3:a:sangoma:freepbx:*",
            VersionRange = "<=17.0.0",
            CveId = "CVE-2025-57819",
            GhsaId = null,
            Severity = "critical",
            Cvss = 9.8,
            Summary = "FreePBX unauthenticated admin authentication bypass (CISA KEV): an unauthenticated attacker can escalate to full admin privileges without credentials.",
            RefUrls = new List<string>
            {
                "https://nvd.nist.gov/vuln/detail/CVE-2025-57819",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "https://www.freepbx.org/security-advisories/",
            },
        },
        new()
        {
            CpePattern = "cpe:2.3:a:sangoma:freepbx:*",
            VersionRange = "<=16.0.40.7",
            CveId = "CVE-2025-61678",
            GhsaId = null,
            Severity = "high",
            Cvss = 8.8,
            Summary = "FreePBX Endpoint Manager arbitrary file upload via crafted fwbrand parameter: an authenticated admin can upload arbitrary files through the brand management module.",
            RefUrls = new List<string>
            {
                "https://nvd.nist.gov/vuln/detail/CVE-2025-61678",
                "https://www.freepbx.org/security-advisories/",
            },
        },
    };

    private static bool VersionInRange(string? range, string? version)
    {
        if (string.IsNullOrWhiteSpace(range) || range.Trim() == "*") return true;
        if (string.IsNullOrWhiteSpace(version))
        {
            // No fingerprinted version → still emit (false-positive bias);
            // the operator review burden is acceptable for HTB-tier panels.
            return true;
        }
        foreach (var raw in range.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var c = raw.Trim();
            if (c.Length == 0) continue;
            string op; string boundary;
            if (c.StartsWith("<=", StringComparison.Ordinal)) { op = "<="; boundary = c[2..].Trim(); }
            else if (c.StartsWith(">=", StringComparison.Ordinal)) { op = ">="; boundary = c[2..].Trim(); }
            else if (c.StartsWith('<')) { op = "<"; boundary = c[1..].Trim(); }
            else if (c.StartsWith('>')) { op = ">"; boundary = c[1..].Trim(); }
            else if (c.StartsWith('=')) { op = "="; boundary = c[1..].Trim(); }
            else { op = "="; boundary = c; }

            int cmp = CpeMatcher.CompareVersions(version!, boundary);
            bool ok = op switch
            {
                "=" => cmp == 0,
                "<" => cmp < 0,
                "<=" => cmp <= 0,
                ">" => cmp > 0,
                ">=" => cmp >= 0,
                _ => false,
            };
            if (!ok) return false;
        }
        return true;
    }
}
