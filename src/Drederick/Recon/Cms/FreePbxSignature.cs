using System.Text.RegularExpressions;
using Drederick.Audit;

namespace Drederick.Recon.Cms;

// --- htb-freepbx-fingerprint --- (GAP-059)
/// <summary>
/// GAP-059 (htb-freepbx-fingerprint): programmatic detector for FreePBX,
/// a web-based open-source VoIP/PBX management system commonly seen on
/// HTB targets. The CVE-2025-57819 → CVE-2025-61678 exploit chain is
/// public and scriptable, making early fingerprinting high-value.
///
/// Detection is multi-signal — none alone is sufficient, but any two from
/// {/admin redirect, framework.css/fwconsole markers, FreePBX/Sangoma HTML
/// title/footer, version from admin footer} push confidence past the
/// threshold. Version is extracted from the admin footer (16.0.40.7-shape).
///
/// Output shape is <see cref="CmsFingerprint"/> — a thin
/// vendor/product/version/cpe record — separate from <see cref="CmsMatch"/>
/// so this detector can be invoked outside the full
/// <see cref="CmsFingerprintTool"/> pipeline (unit tests, ad-hoc LLM-driven
/// probes, future post-ex web triage).
/// </summary>
public static class FreePbxSignature
{
    /// <summary>Stable corpus entry name — used by the YAML chain dedupe.</summary>
    public const string EntryName = "FreePBX";

    public const string Vendor = "sangoma";
    public const string Product = "freepbx";

    private const string CpeTemplate = "cpe:2.3:a:sangoma:freepbx:{version}:*:*:*:*:*:*:*";

    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(250);

    // HTML markers — each contributes one confidence point.
    private static readonly Regex TitleMarker = new(
        @"<title>\s*FreePBX\s*(?:Administration)?\s*</title>",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    private static readonly Regex SangomaPhrase = new(
        @"(?:FreePBX|Sangoma)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    private static readonly Regex FrameworkCss = new(
        @"framework\.css",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    private static readonly Regex FwconsoleMarker = new(
        @"fwconsole",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    private static readonly Regex AdminFooterPhrase = new(
        @"(?:FreePBX\s+Administration|Sangoma\s+Technologies)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    // Version extractors — first match wins.
    // FreePBX footer typically shows: "FreePBX 16.0.40.7"
    private static readonly Regex FooterVersion = new(
        @"FreePBX\s+v?([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    private static readonly Regex MetaVersion = new(
        @"<meta[^>]*content\s*=\s*['""]FreePBX\s+([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)['""]",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RxTimeout);

    /// <summary>
    /// Examine a root fetch and emit a <see cref="CmsFingerprint"/> if the
    /// combined signal set crosses the confidence threshold (>= 2). Returns
    /// <c>null</c> when nothing matches.
    /// </summary>
    /// <param name="html">Truncated HTML body of the root page.</param>
    /// <param name="cookieNames">Set-Cookie names parsed off the response.</param>
    /// <param name="headers">Flat <c>Header: value</c> string (lower or mixed case).</param>
    /// <param name="path">Request path that produced the response (for /admin hits).</param>
    /// <param name="audit">Optional audit log — emits <c>cms.fingerprint</c> on match.</param>
    /// <param name="target">Target identifier recorded in the audit event.</param>
    public static CmsFingerprint? Detect(
        string? html,
        IEnumerable<string>? cookieNames,
        string? headers,
        string? path = "/",
        AuditLog? audit = null,
        string? target = null)
    {
        html ??= string.Empty;
        headers ??= string.Empty;
        var cookies = (cookieNames ?? Array.Empty<string>())
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim())
            .ToList();

        int confidence = 0;
        var signals = new List<string>();

        if (SafeMatch(TitleMarker, html)) { confidence++; signals.Add("html:title=FreePBX"); }
        if (SafeMatch(SangomaPhrase, html)) { confidence++; signals.Add("html:FreePBX|Sangoma"); }
        if (SafeMatch(FrameworkCss, html)) { confidence++; signals.Add("html:framework.css"); }
        if (SafeMatch(FwconsoleMarker, html)) { confidence++; signals.Add("html:fwconsole"); }
        if (SafeMatch(AdminFooterPhrase, html)) { confidence++; signals.Add("html:admin-footer"); }

        // /admin redirect is a strong signal
        bool adminPath = !string.IsNullOrEmpty(path)
            && path!.StartsWith("/admin", StringComparison.OrdinalIgnoreCase);
        if (adminPath && confidence > 0)
        {
            confidence++;
            signals.Add("path:/admin");
        }

        // FreePBX session cookie
        foreach (var c in cookies)
        {
            if (c.Equals("FREEPBX_SESSION", StringComparison.OrdinalIgnoreCase) ||
                c.Equals("PHPSESSID", StringComparison.OrdinalIgnoreCase) && confidence > 0)
            {
                confidence++;
                signals.Add($"cookie:{c}");
                break;
            }
        }

        if (confidence < 2) return null;

        string? version = ExtractVersion(html);
        string cpe = CpeTemplate.Replace("{version}",
            string.IsNullOrWhiteSpace(version) ? "*" : version!,
            StringComparison.OrdinalIgnoreCase);

        var fp = new CmsFingerprint(Vendor, Product, version, cpe, confidence, signals);

        audit?.Record("cms.fingerprint", new Dictionary<string, object?>
        {
            ["product"] = Product,
            ["vendor"] = Vendor,
            ["name"] = "freepbx",
            ["target"] = target,
            ["version"] = version,
            ["cpe"] = cpe,
            ["confidence"] = confidence,
            ["signals"] = signals,
        });

        return fp;
    }

    /// <summary>
    /// Convenience wrapper around <see cref="Detect"/> that takes raw
    /// Set-Cookie header values and parses cookie names off them.
    /// </summary>
    public static CmsFingerprint? DetectFromSetCookies(
        string? html,
        IEnumerable<string>? setCookieHeaders,
        string? headers = null,
        string? path = "/",
        AuditLog? audit = null,
        string? target = null)
    {
        var names = new List<string>();
        if (setCookieHeaders is not null)
        {
            foreach (var raw in setCookieHeaders)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                var eq = raw.IndexOf('=');
                if (eq <= 0) continue;
                names.Add(raw[..eq].Trim());
            }
        }
        return Detect(html, names, headers, path, audit, target);
    }

    private static string? ExtractVersion(string body)
    {
        if (string.IsNullOrEmpty(body)) return null;
        try
        {
            var m = FooterVersion.Match(body);
            if (m.Success && m.Groups.Count > 1) return m.Groups[1].Value;
            m = MetaVersion.Match(body);
            if (m.Success && m.Groups.Count > 1) return m.Groups[1].Value;
        }
        catch (RegexMatchTimeoutException) { /* adversarial body — skip */ }
        return null;
    }

    private static bool SafeMatch(Regex rx, string input)
    {
        try { return rx.IsMatch(input); }
        catch (RegexMatchTimeoutException) { return false; }
    }

    /// <summary>
    /// Build a YAML-equivalent <see cref="CmsFingerprintEntry"/> for the
    /// <see cref="CmsFingerprintTool"/> corpus chain. Used as a backstop
    /// when the embedded YAML resource is absent or trimmed.
    /// </summary>
    internal static CmsFingerprintEntry BuildEntry()
    {
        return new CmsFingerprintEntry
        {
            Name = EntryName,
            Description = "FreePBX — open-source VoIP/PBX management (GAP-059 programmatic backstop)",
            ConfidenceRequired = 2,
            CpeTemplate = CpeTemplate,
            Signals = new CmsSignals
            {
                Cookies = new List<string> { "FREEPBX_SESSION", "PHPSESSID" },
                MetaGenerator = new List<string> { "FreePBX" },
                HtmlPatterns = new List<string>
                {
                    @"(?i)<title>\s*FreePBX",
                    @"(?i)FreePBX|Sangoma",
                    @"(?i)framework\.css",
                    @"(?i)fwconsole",
                    @"(?i)FreePBX\s+Administration",
                },
                HeaderPatterns = new List<string>(),
                PathProbes = new List<CmsPathProbe>
                {
                    new()
                    {
                        Path = "/admin",
                        ExpectStatus = new List<int> { 200, 302 },
                        ExpectBodyContains = new List<string> { "FreePBX" },
                    },
                },
            },
            VersionExtract = new List<CmsVersionExtract>
            {
                new() { Regex = @"(?i)FreePBX\s+v?([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)", Source = "html" },
                new() { Regex = @"(?i)<meta[^>]*content\s*=\s*['""]FreePBX\s+([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)['""]", Source = "html" },
            },
        };
    }
}
