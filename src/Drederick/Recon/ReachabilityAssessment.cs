using System.Text.Json.Serialization;

namespace Drederick.Recon;

// --- htb-reachability-gate --- (GAP-058)

/// <summary>
/// Verdict on whether a scanned host actually produced any sign of life.
/// </summary>
/// <remarks>
/// Learning from HTB <c>connected</c> (2026-06-18): drederick ran two nmap
/// passes (<c>returncode=0</c>) against an unreachable host and serialized
/// <c>"no open TCP ports observed"</c> as ground truth — ringing the bell on a
/// live box. A false "no services" is worse than a crash because it looks like a
/// finished fight. This verdict lets the reporter (and a future retry gate /
/// autopilot finalize check) tell "reachable, no services" apart from "no
/// liveness signal at all — re-probe before finalizing."
/// </remarks>
public enum ReachabilityVerdict
{
    /// <summary>At least one open TCP port was observed.</summary>
    Reachable,

    /// <summary>
    /// No open TCP ports, but the host produced other liveness evidence (an HTTP
    /// response, a TLS/service reply). Usually means the scan undercounted (parse
    /// drop, limited port set) rather than "no services."
    /// </summary>
    ReachableNoOpenPorts,

    /// <summary>
    /// No open TCP ports and no liveness signal whatsoever. On an Easy box this is
    /// almost always a reachability artifact (host slow to boot, dropped probes,
    /// VPN) — not "no services." Must be flagged, not finalized.
    /// </summary>
    Unreachable,
}

/// <summary>
/// Pure, network-free classifier over an already-collected <see cref="HostFinding"/>.
/// Decides whether an empty port list reflects reality or a dead/undercounted scan.
/// </summary>
/// <remarks>
/// <para>
/// This type touches no network and resolves no scope: it reads findings the
/// recon tools already gathered (so <c>@invariant-id:scope-in-every-tool</c> does
/// not apply). It is stateless/static (<c>@invariant-id:thread-safety</c>).
/// </para>
/// <para>
/// Liveness signals counted (any one ⇒ the host is up): an open TCP port (nmap or
/// native scan), an HTTP response with a status code (even 401/403/5xx proves the
/// host answered), or a TLS handshake / service reply. DNS resolution is
/// deliberately <b>not</b> a liveness signal — it proves a name resolves, not that
/// the target host is up.
/// </para>
/// </remarks>
public sealed record ReachabilityAssessment(
    ReachabilityVerdict Verdict,
    int OpenPortCount,
    IReadOnlyList<string> LivenessSignals,
    bool ScanAttempted,
    string Reason)
{
    /// <summary>
    /// True when the result must not be treated as completed recon — the host
    /// showed no sign of life and should be re-probed before finalizing.
    /// </summary>
    [JsonIgnore]
    public bool IsSuspicious => Verdict == ReachabilityVerdict.Unreachable;

    /// <summary>
    /// Classify <paramref name="host"/>. Never throws on a partially-populated
    /// finding; missing sections are treated as "no signal."
    /// </summary>
    public static ReachabilityAssessment Assess(HostFinding host)
    {
        ArgumentNullException.ThrowIfNull(host);

        int nmapPorts = host.Nmap?.OpenPorts?.Count ?? 0;
        int nativePorts = host.NativeScan?.OpenPorts?.Count ?? 0;
        int openPortCount = nmapPorts + nativePorts;

        bool scanAttempted = host.Nmap is not null || host.NativeScan is not null;

        var signals = new List<string>();

        // HTTP: a status code (any) means the host answered on that port.
        foreach (var h in host.Http)
        {
            if (h.Status is int code)
                signals.Add($"http {code} {h.Url}".TrimEnd());
        }

        // TLS handshake that produced a certificate/version = the host answered.
        foreach (var t in host.Tls)
        {
            if (string.IsNullOrEmpty(t.Error) &&
                (!string.IsNullOrEmpty(t.TlsVersion) || !string.IsNullOrEmpty(t.Subject)))
                signals.Add($"tls :{t.Port}");
        }

        // Application-layer service replies are only ever populated when a service
        // actually responded on an open port.
        AddIfAny(signals, "ssh", host.Ssh.Count);
        AddIfAny(signals, "smb", host.Smb.Count);
        AddIfAny(signals, "ftp", host.Ftp.Count);
        AddIfAny(signals, "ldap", host.Ldap.Count);
        AddIfAny(signals, "rpc", host.Rpc.Count);
        AddIfAny(signals, "kerberos", host.Kerberos.Count);
        AddIfAny(signals, "snmp", host.Snmp.Count);
        AddIfAny(signals, "smtp", host.SmtpEnum.Count);

        if (openPortCount > 0)
        {
            return new ReachabilityAssessment(
                ReachabilityVerdict.Reachable,
                openPortCount,
                signals,
                scanAttempted,
                $"{openPortCount} open TCP port(s) observed.");
        }

        if (signals.Count > 0)
        {
            return new ReachabilityAssessment(
                ReachabilityVerdict.ReachableNoOpenPorts,
                0,
                signals,
                scanAttempted,
                "No open TCP ports, but the host responded on: " +
                string.Join(", ", signals) +
                ". Scan coverage may be incomplete (port parse drop or limited port set) — " +
                "verify before treating this as 'no services'.");
        }

        string why = scanAttempted
            ? "No open TCP ports and no liveness signal (no HTTP response, no TLS/service reply)."
            : "No port scan was recorded for this host, and no other liveness signal was seen.";

        return new ReachabilityAssessment(
            ReachabilityVerdict.Unreachable,
            0,
            signals,
            scanAttempted,
            why +
            " On an Easy box this is almost always a reachability artifact " +
            "(host slow to boot, dropped probes, VPN) rather than 'no services'. " +
            "Re-probe with backoff before finalizing; do NOT treat this as completed recon.");
    }

    private static void AddIfAny(List<string> signals, string label, int count)
    {
        if (count > 0) signals.Add(label);
    }
}

// --- end htb-reachability-gate ---
