using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace PacketHound.Core;

/// <summary>
/// A rule limited to one remote port of one protocol (TCP port 443, say). Unlike a destination, Windows Firewall
/// matches this itself: it's kept in the rule's own Protocol and RemotePorts, not in its description.
/// </summary>
public sealed record RulePort(int Protocol, int Port)
{
    public const int Tcp = 6;
    public const int Udp = 17;

    static readonly Dictionary<int, string> WellKnown = new()
    {
        [20] = "FTP data", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP", [53] = "DNS",
        [67] = "DHCP", [80] = "HTTP", [110] = "POP3", [123] = "NTP", [137] = "NetBIOS", [143] = "IMAP",
        [161] = "SNMP", [389] = "LDAP", [443] = "HTTPS", [445] = "SMB", [465] = "SMTPS", [587] = "SMTP",
        [853] = "DNS over TLS", [993] = "IMAPS", [995] = "POP3S", [1194] = "OpenVPN", [1900] = "SSDP",
        [3389] = "Remote Desktop", [3478] = "STUN", [5353] = "mDNS", [5355] = "LLMNR", [8080] = "HTTP alt",
        [8443] = "HTTPS alt",
    };

    /// <summary>What a port is usually for ("HTTPS" for 443), or null.</summary>
    public static string? ServiceName(int port) => WellKnown.TryGetValue(port, out var name) ? name : null;

    public string ProtocolName => Protocol == Tcp ? "TCP" : "UDP";

    /// <summary>"TCP port 443 (HTTPS)".</summary>
    public string Label => $"{ProtocolName} port {Port}" + (ServiceName(Port) is { } s ? $" ({s})" : "");

    /// <summary>"TCP 443", for rule names.</summary>
    public string ShortLabel => $"{ProtocolName} {Port}";

    public bool Matches(int protocol, int port) => protocol == Protocol && port == Port;

    /// <summary>A TCP or UDP connection to a real port can be limited to it; others (ICMP, say) can't.</summary>
    public static RulePort? ForConnection(int protocol, int port) =>
        protocol is Tcp or Udp && port is > 0 and <= 65535 ? new RulePort(protocol, port) : null;

    /// <summary>
    /// The port of a firewall rule limited to exactly one TCP or UDP port; null for any other rule (any protocol,
    /// a port range or list, or a protocol without ports).
    /// </summary>
    public static RulePort? FromRule(int protocol, string? remotePorts) =>
        protocol is Tcp or Udp && int.TryParse(remotePorts, NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? ForConnection(protocol, port) : null;

    /// <summary>Reads a port number the user typed. Null when it isn't one, with the reason in <paramref name="error"/>.</summary>
    public static RulePort? Parse(int protocol, string text, out string? error)
    {
        error = null;
        var t = text.Trim();
        if (t.Length == 0)
        {
            error = "Enter a port number.";
            return null;
        }
        if (int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && ForConnection(protocol, port) is { } result)
            return result;
        error = "Enter a single port number from 1 to 65535.";
        return null;
    }
}

public static class RuleScopeText
{
    /// <summary>
    /// What a rule covers: <paramref name="any"/> for every connection, otherwise its destination and/or port,
    /// such as "api.example.com", "TCP port 443 (HTTPS)" or "api.example.com, TCP port 443 (HTTPS)".
    /// </summary>
    public static string For(RuleDestination? destination, RulePort? port, string any = "Any connection") =>
        destination == null && port == null ? any : string.Join(", ", new[] { destination?.Label, port?.Label }.OfType<string>());
}
