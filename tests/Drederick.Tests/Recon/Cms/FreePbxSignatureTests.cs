using System.Net;
using System.Net.Http;
using System.Text;
using Drederick.Audit;
using Drederick.Recon;
using Drederick.Recon.Cms;
using Drederick.Scope;
using Xunit;

namespace Drederick.Tests.Recon.Cms;

// --- htb-freepbx-fingerprint --- (GAP-059)
/// <summary>
/// Unit tests proving <see cref="FreePbxSignature"/> detects FreePBX from
/// multi-signal HTML/header/cookie/path markers, extracts version
/// (16.0.40.7-shape), and chains CVE-2025-57819 → CVE-2025-61678 (the
/// public unauth admin bypass → file upload exploit path).
/// </summary>
public class FreePbxSignatureTests
{
    private static AuditLog NewAudit(out string path)
    {
        path = Path.Combine(Path.GetTempPath(), $"drederick-freepbx-{Guid.NewGuid():N}.jsonl");
        return new AuditLog(path);
    }

    [Fact]
    public void Detects_FromMinimalHtmlAndPath()
    {
        const string html = """
            <html><head><title>FreePBX Administration</title>
            <link rel="stylesheet" href="/admin/assets/framework.css"/></head>
            <body><div id="freepbx">FreePBX Administration</div></body></html>
            """;
        var fp = FreePbxSignature.Detect(
            html,
            cookieNames: new[] { "PHPSESSID" },
            headers: "Server: Apache\n",
            path: "/admin");

        Assert.NotNull(fp);
        Assert.Equal("sangoma", fp!.Vendor);
        Assert.Equal("freepbx", fp.Product);
        Assert.True(fp.Confidence >= 2);
        Assert.Contains(fp.Signals, s => s.Contains("FreePBX", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(fp.Signals, s => s.Contains("framework.css", StringComparison.OrdinalIgnoreCase));
        Assert.StartsWith("cpe:2.3:a:sangoma:freepbx:", fp.Cpe);
    }

    [Fact]
    public void Detects_VersionFromAdminFooter()
    {
        const string html = """
            <html><head><title>FreePBX</title>
            <link rel="stylesheet" href="/admin/assets/framework.css"/>
            </head>
            <body>
                <div class="content">
                    <h1>FreePBX Administration</h1>
                    <p>Some content about PBX management</p>
                </div>
                <footer>
                    <!-- FreePBX 16.0.40.7 -->
                    <p>Powered by FreePBX 16.0.40.7</p>
                    <p>&copy; 2025 Sangoma Technologies</p>
                </footer>
            </body></html>
            """;

        var fp = FreePbxSignature.Detect(
            html,
            cookieNames: new[] { "FREEPBX_SESSION" },
            headers: null,
            path: "/admin");
        Assert.NotNull(fp);
        Assert.Equal("16.0.40.7", fp!.Version);
        Assert.Equal("cpe:2.3:a:sangoma:freepbx:16.0.40.7:*:*:*:*:*:*:*", fp.Cpe);

        // Also test extraction from meta tag
        var metaFp = FreePbxSignature.Detect(
            html: """
                <html><head><title>FreePBX Administration</title>
                <meta name="version" content="FreePBX 15.0.30.2"/>
                <link rel="stylesheet" href="/admin/assets/framework.css"/>
                </head></html>
                """,
            cookieNames: new[] { "FREEPBX_SESSION" },
            headers: null,
            path: "/admin");
        Assert.NotNull(metaFp);
        Assert.Equal("15.0.30.2", metaFp!.Version);
    }

    [Fact]
    public void DoesNotMatch_WordPressFixture()
    {
        const string wp = """
            <html><head><meta name="generator" content="WordPress 6.4.1"/>
            <link rel="stylesheet" href="/wp-content/themes/twentytwentythree/style.css"/>
            </head><body>blog</body></html>
            """;
        var fp = FreePbxSignature.Detect(
            wp,
            cookieNames: new[] { "wordpress_logged_in_abc", "wp-settings-1" },
            headers: "Server: Apache\nX-Powered-By: PHP/8.2\n",
            path: "/");
        Assert.Null(fp);
    }

    [Fact]
    public void DoesNotMatch_PterodactylFixture()
    {
        const string pterodactyl = """
            <html><head><title>Pterodactyl</title>
            <link rel="manifest" href="/assets/manifest.json"/></head>
            <body><div id="pterodactyl"></div></body></html>
            """;
        var fp = FreePbxSignature.Detect(
            pterodactyl,
            cookieNames: new[] { "pterodactyl_session" },
            headers: "Server: nginx\nX-Powered-By: Laravel\n",
            path: "/");
        Assert.Null(fp);
    }

    [Fact]
    public void CveCorpus_AlwaysProducesTwoEntries()
    {
        Assert.Equal(2, FreePbxCveCorpus.EntryCount);
        Assert.Equal(2, FreePbxCveCorpus.BuiltinEntries().Count);

        // AppliesTo accepts sangoma/freepbx and product-only matches.
        Assert.True(FreePbxCveCorpus.AppliesTo("sangoma", "freepbx"));
        Assert.True(FreePbxCveCorpus.AppliesTo("sangoma", null));
        Assert.True(FreePbxCveCorpus.AppliesTo(null, "freepbx"));
        Assert.False(FreePbxCveCorpus.AppliesTo("pterodactyl", "panel"));
        Assert.False(FreePbxCveCorpus.AppliesTo("automattic", "wordpress"));

        // With a concrete version the entries inside their version ranges must fire.
        // 16.0.40.7 is <=16.0.40.7 (CVE-2025-61678) and <=17.0.0 (CVE-2025-57819)
        var matched = FreePbxCveCorpus.Match("16.0.40.7");
        Assert.Contains(matched, m => m.CveId == "CVE-2025-57819");
        Assert.Contains(matched, m => m.CveId == "CVE-2025-61678");

        // Chain order is preserved: 57819 (unauth bypass) → 61678 (file upload)
        Assert.Equal("CVE-2025-57819", matched[0].CveId);
        Assert.Equal("CVE-2025-61678", matched[1].CveId);

        // Unknown version → false-positive bias, both entries emitted.
        var unknown = FreePbxCveCorpus.Match(null);
        Assert.Equal(2, unknown.Count);
        Assert.Contains(unknown, m => m.CveId == "CVE-2025-57819");
        Assert.Contains(unknown, m => m.CveId == "CVE-2025-61678");

        // Out-of-range version → fixed builds drop out of the pack.
        var fixedBuild = FreePbxCveCorpus.Match("18.0.0");
        Assert.DoesNotContain(fixedBuild, m => m.CveId == "CVE-2025-57819");
        Assert.DoesNotContain(fixedBuild, m => m.CveId == "CVE-2025-61678");
    }

    [Fact]
    public void AuditEvent_CmsFingerprintFreePbx_Recorded()
    {
        var audit = NewAudit(out var path);
        try
        {
            const string html = """
                <html><head><title>FreePBX</title>
                <link rel="stylesheet" href="/admin/assets/framework.css"/></head>
                <body><!-- FreePBX 16.0.40.7 --></body></html>
                """;
            var fp = FreePbxSignature.Detect(
                html,
                cookieNames: new[] { "FREEPBX_SESSION" },
                headers: null,
                path: "/admin",
                audit: audit,
                target: "10.10.11.48");
            Assert.NotNull(fp);
        }
        finally
        {
            audit.Dispose();
        }

        var lines = File.ReadAllLines(path);
        Assert.Contains(lines, l =>
            l.Contains("\"event\":\"cms.fingerprint\"", StringComparison.Ordinal)
            && l.Contains("freepbx", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task CmsFingerprintTool_OutOfScopeTarget_Throws()
    {
        // Parent-tool scope invariant — the programmatic FreePBX
        // signature is registered into CmsFingerprintTool's corpus chain,
        // so out-of-scope requests must still be refused by the tool's
        // own _scope.Require gate (GAP-032 pattern). No requests should
        // ever leave the box.
        var scope = ScopeLoader.Parse("10.0.0.0/24");
        var auditPath = Path.Combine(Path.GetTempPath(), $"drederick-freepbx-scope-{Guid.NewGuid():N}.jsonl");
        using var audit = new AuditLog(auditPath);
        var handler = new CountingHandler();
        var tool = new CmsFingerprintTool(
            scope, audit,
            dnsResolver: null,
            handlerFactory: _ => handler,
            corpus: null,
            timeout: TimeSpan.FromSeconds(2));

        await Assert.ThrowsAsync<ScopeException>(
            () => tool.FingerprintAsync("8.8.8.8", 80));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void BuildEntry_RegistersInChainUnderStableName()
    {
        var entry = FreePbxSignature.BuildEntry();
        Assert.Equal(FreePbxSignature.EntryName, entry.Name);
        Assert.Equal("cpe:2.3:a:sangoma:freepbx:{version}:*:*:*:*:*:*:*", entry.CpeTemplate);
        Assert.Contains("FREEPBX_SESSION", entry.Signals.Cookies);
        Assert.True(entry.ConfidenceRequired >= 2);
    }

    [Fact]
    public void BuildEntry_NameMatchesPublicConstant()
    {
        var entry = FreePbxSignature.BuildEntry();
        Assert.Equal(FreePbxSignature.EntryName, entry.Name);
        Assert.Equal("cpe:2.3:a:sangoma:freepbx:{version}:*:*:*:*:*:*:*", entry.CpeTemplate);
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = new();
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)
            {
                Content = new StringContent("", Encoding.UTF8, "text/plain"),
            });
        }
    }
}
