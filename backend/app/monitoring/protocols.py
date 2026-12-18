from typing import NamedTuple, Optional

# How TShark names the transport layers
TRANSPORTS = {
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
    "icmpv6": "ICMPv6",
    "igmp": "IGMP",
    "sctp": "SCTP",
}

# Layers that only carry other layers. They are never an "application protocol".
NOISE = {
    "eth", "ethertype", "vlan", "ip", "ipv6", "sll", "sll2", "null", "loop",
    "raw", "ppp", "pppoes", "pppoed", "mpls", "fr", "chdlc",
}

# Layers TShark adds for content types, not protocols we want to report
IGNORED_APP = {
    "data", "text", "xml", "json", "media", "png", "gif", "jpeg",
    "urlencoded-form", "mime_multipart", "line-based-text",
}

# TShark's short name -> the name we display
APP_NAMES = {
    "dns": "DNS", "mdns": "mDNS", "llmnr": "LLMNR",
    "http": "HTTP", "http2": "HTTP/2", "http3": "HTTP/3",
    "tls": "TLS", "ssl": "TLS", "dtls": "DTLS", "quic": "QUIC",
    "dhcp": "DHCP", "bootp": "DHCP", "dhcpv6": "DHCPv6",
    "ntp": "NTP", "ssdp": "SSDP", "nbns": "NBNS", "nbdgm": "NBDS",
    "ssh": "SSH", "ftp": "FTP", "smtp": "SMTP", "imap": "IMAP", "pop": "POP3",
    "smb": "SMB", "smb2": "SMB", "rdp": "RDP", "wg": "WireGuard",
    "isakmp": "IKE", "stun": "STUN", "rtp": "RTP", "mqtt": "MQTT",
    "esp": "ESP", "gre": "GRE", "stp": "STP", "lldp": "LLDP",
}

# Protocols whose content is encrypted. Only used when TShark (or the header) confirmed it.
ENCRYPTED = {"HTTPS", "TLS", "DTLS", "QUIC", "HTTP/3", "SSH", "WireGuard", "ESP"}

# On these ports a TLS-looking connection is called HTTPS
HTTPS_PORTS = {443, 8443}

# Port-based guesses, used ONLY when TShark names no application protocol
TCP_PORTS = {
    80: "HTTP", 8000: "HTTP", 8008: "HTTP", 8080: "HTTP", 8888: "HTTP",
    443: "HTTPS", 8443: "HTTPS",
    53: "DNS", 22: "SSH", 21: "FTP",
    25: "SMTP", 465: "SMTP", 587: "SMTP",
    110: "POP3", 995: "POP3", 143: "IMAP", 993: "IMAP",
    445: "SMB", 3389: "RDP",
}
UDP_PORTS = {
    53: "DNS", 5353: "mDNS", 5355: "LLMNR",
    67: "DHCP", 68: "DHCP", 123: "NTP", 1900: "SSDP",
    137: "NBNS", 138: "NBNS",
    443: "QUIC",
    500: "IKE", 4500: "IKE",
    1194: "VPN tunnel", 51820: "VPN tunnel",
}


class Identified(NamedTuple):
    transport: str                 # TCP, UDP, ICMP, ICMPv6, IGMP, SCTP, ARP or Other
    protocol: str                  # the name we display, for example HTTPS
    basis: str                     # header | dissector | port_guess
    encrypted: bool                # True only when the protocol is confirmed encrypted
    src_port: Optional[int]
    dst_port: Optional[int]


def network_layer(tokens: list[str]) -> str:
    """Which network layer comes first in the stack: ipv4, ipv6, arp or other."""
    for tok in tokens:
        if tok == "ip":
            return "ipv4"
        if tok == "ipv6":
            return "ipv6"
        if tok == "arp":
            return "arp"
    return "other"


def _find_app(rest: list[str]) -> Optional[str]:
    """The first real application layer after the transport layer, if there is one."""
    for tok in rest:
        if tok.startswith("_ws") or tok.startswith("image-") or tok in IGNORED_APP:
            continue
        if tok in NOISE or tok.startswith("ipv6."):
            return None  # a tunnel's inner headers are not an application
        return tok
    return None


def _other_name(tokens: list[str]) -> str:
    """Name for packets with no TCP, UDP or ICMP (for example ESP, GRE, STP)."""
    for tok in reversed(tokens):
        if tok in NOISE or tok.startswith("_ws") or tok.startswith("ipv6.") or tok in IGNORED_APP:
            continue
        return APP_NAMES.get(tok, tok.upper())
    if "ip" in tokens or "ipv6" in tokens:
        return "IP"
    return "Other"


def _port_guess(label: str, sport: Optional[int], dport: Optional[int]) -> Optional[str]:
    table = TCP_PORTS if label == "TCP" else UDP_PORTS
    for port in (dport, sport):          # the server port is usually the destination
        if port is not None and port in table:
            return table[port]
    return None


def classify(
    tokens: list[str],
    tcp_ports: tuple[Optional[int], Optional[int]],
    udp_ports: tuple[Optional[int], Optional[int]],
) -> Identified:
    """
    tokens: the protocol stack split into lower-case names, for example
            ["eth", "ethertype", "ip", "tcp", "tls"].
    Ports are taken only from the transport layer that really is the outer one,
    so an ICMP error that carries a copy of a TCP header never shows ports.
    """
    transport = next((tok for tok in tokens if tok in TRANSPORTS), None)

    if transport is None:
        if "arp" in tokens:
            return Identified("ARP", "ARP", "header", False, None, None)
        name = _other_name(tokens)
        return Identified("Other", name, "header", name in ENCRYPTED, None, None)

    label = TRANSPORTS[transport]
    if transport not in ("tcp", "udp"):
        return Identified(label, label, "header", False, None, None)

    sport, dport = tcp_ports if transport == "tcp" else udp_ports
    app = _find_app(tokens[tokens.index(transport) + 1:])

    if app:
        name = APP_NAMES.get(app, app.upper())
        if name == "TLS" and (sport in HTTPS_PORTS or dport in HTTPS_PORTS):
            name = "HTTPS"
        return Identified(label, name, "dissector", name in ENCRYPTED, sport, dport)

    guess = _port_guess(label, sport, dport)
    if guess:
        return Identified(label, guess, "port_guess", False, sport, dport)

    return Identified(label, label, "header", False, sport, dport)