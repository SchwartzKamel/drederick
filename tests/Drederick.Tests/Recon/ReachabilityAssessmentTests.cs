using Drederick.Recon;
using Drederick.Reporting;
using Xunit;

namespace Drederick.Tests.Recon;

// --- htb-reachability-gate --- (GAP-058)

/// <summary>
/// Proves the reachability gate: drederick must tell a dead/undercounted scan
/// apart from a genuinely empty host, so it never serializes a live box as
/// "no services" (the HTB connected, 2026-06-18 whiff). The classifier is the
/// deterministic backpressure; the report assertions prove the end-to-end seam.
/// </summary>
public class ReachabilityAssessmentTests
{
    private static HostFinding Host(string target = "10.129.15.233") =>
        new() { Target = target, Started = "2026-06-18T05:42:00Z" };

    // ---- classifier verdicts ------------------------------------------------

    [Fact]
    public void DeadHost_ScanRanButEmpty_IsUnreachable()
    {
        // nmap ran (returncode 0) but found nothing, nothing else responded.
        var h = Host();
        h.Nmap = new NmapResult(); // attempted, zero ports

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.Unreachable, r.Verdict);
        Assert.True(r.IsSuspicious);
        Assert.True(r.ScanAttempted);
        Assert.Equal(0, r.OpenPortCount);
        Assert.Empty(r.LivenessSignals);
    }

    [Fact]
    public void OpenPorts_IsReachable()
    {
        var h = Host();
        h.Nmap = new NmapResult { OpenPorts = { new NmapPort { Port = 443, Service = "https" } } };

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.Reachable, r.Verdict);
        Assert.False(r.IsSuspicious);
        Assert.Equal(1, r.OpenPortCount);
    }

    [Fact]
    public void NativeScanPorts_CountTowardReachable_EvenWhenNmapEmpty()
    {
        var h = Host();
        h.Nmap = new NmapResult(); // empty
        h.NativeScan = new NativeScanResult { OpenPorts = { new NmapPort { Port = 22 } } };

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.Reachable, r.Verdict);
        Assert.Equal(1, r.OpenPortCount);
    }

    [Fact]
    public void HttpResponded_ButZeroPorts_IsReachableNoOpenPorts()
    {
        // The Pterodactyl-style undercount: host clearly answered HTTP, yet the
        // port list came back empty (parse drop / limited range).
        var h = Host();
        h.Nmap = new NmapResult();
        h.Http.Add(new HttpResult { Url = "https://10.129.15.233/admin", Status = 403 });

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.ReachableNoOpenPorts, r.Verdict);
        Assert.False(r.IsSuspicious);
        Assert.Contains(r.LivenessSignals, s => s.Contains("http 403"));
    }

    [Fact]
    public void HttpError_IsNotLiveness()
    {
        // A connection-refused / timeout probe is NOT proof the host is up.
        var h = Host();
        h.Nmap = new NmapResult();
        h.Http.Add(new HttpResult { Url = "https://10.129.15.233/", Error = "connection refused", Reason = "connection_refused" });

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.Unreachable, r.Verdict);
        Assert.Empty(r.LivenessSignals);
    }

    [Fact]
    public void TlsHandshake_IsLiveness()
    {
        var h = Host();
        h.Nmap = new NmapResult();
        h.Tls.Add(new TlsResult { Port = 443, TlsVersion = "TLSv1.3", Subject = "CN=connected.htb" });

        var r = ReachabilityAssessment.Assess(h);

        Assert.Equal(ReachabilityVerdict.ReachableNoOpenPorts, r.Verdict);
        Assert.Contains("tls :443", r.LivenessSignals);
    }

    [Fact]
    public void NoScanRecorded_IsUnreachable_AndFlagsScanNotAttempted()
    {
        var r = ReachabilityAssessment.Assess(Host());

        Assert.Equal(ReachabilityVerdict.Unreachable, r.Verdict);
        Assert.False(r.ScanAttempted);
        Assert.Contains("No port scan was recorded", r.Reason);
    }

    [Fact]
    public void NullHost_Throws() =>
        Assert.Throws<ArgumentNullException>(() => ReachabilityAssessment.Assess(null!));

    // ---- report integration (end-to-end seam) -------------------------------

    private static string RenderReport(HostFinding h)
    {
        var path = Path.Combine(Path.GetTempPath(), "drederick-reach-" + Guid.NewGuid().ToString("N") + ".md");
        try
        {
            MarkdownReport.Write(path, new[] { h }, "test-scope");
            return File.ReadAllText(path);
        }
        finally
        {
            try { File.Delete(path); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Report_DeadHost_FlagsReconIncomplete_AndDropsNoServicesLine()
    {
        var h = Host();
        h.Nmap = new NmapResult();

        var md = RenderReport(h);

        Assert.Contains("RECON INCOMPLETE", md);
        Assert.DoesNotContain("_no open TCP ports observed_", md);
    }

    [Fact]
    public void Report_HostWithPorts_RendersTable_Unchanged()
    {
        var h = Host();
        h.Nmap = new NmapResult { OpenPorts = { new NmapPort { Port = 443, Protocol = "tcp", Service = "https" } } };

        var md = RenderReport(h);

        Assert.Contains("| Port | Proto | Service | Product | Version |", md);
        Assert.DoesNotContain("RECON INCOMPLETE", md);
    }

    [Fact]
    public void Report_HttpOnlyHost_RendersSoftNote_NotIncompleteWarning()
    {
        var h = Host();
        h.Nmap = new NmapResult();
        h.Http.Add(new HttpResult { Url = "https://10.129.15.233/admin", Status = 200 });

        var md = RenderReport(h);

        Assert.Contains("no open TCP ports in scanned range", md);
        Assert.DoesNotContain("RECON INCOMPLETE", md);
    }
}

// --- end htb-reachability-gate ---
