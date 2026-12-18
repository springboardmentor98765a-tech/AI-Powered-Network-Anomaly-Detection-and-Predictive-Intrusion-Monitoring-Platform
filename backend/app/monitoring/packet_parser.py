from dataclasses import asdict, dataclass
from typing import Optional

from app.monitoring.direction import DirectionClassifier
from app.monitoring.protocols import classify, network_layer

FIELD_COUNT = 12   # must match CAPTURE_FIELDS in capture_service.py

_FLAG_BITS = (
    (0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
    (0x04, "RST"), (0x08, "PSH"), (0x20, "URG"),
)


def flags_to_text(flags: Optional[int]) -> str:
    """For example 0x12 becomes 'SYN,ACK'."""
    if flags is None:
        return ""
    return ",".join(name for bit, name in _FLAG_BITS if flags & bit)


@dataclass(slots=True)
class PacketRecord:
    """Metadata of one packet. There is deliberately no payload field."""
    timestamp: float            # when the packet was captured (seconds since 1970)
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    transport: str              # TCP, UDP, ICMP, ICMPv6, IGMP, SCTP, ARP or Other
    protocol: str               # display name, for example HTTPS or DNS
    basis: str                  # header | dissector | port_guess
    encrypted: bool             # True only when confirmed encrypted
    length: int                 # frame length in bytes (the same as Wireshark's Frame length)
    direction: str              # outgoing | incoming | local | broadcast_multicast | link_layer | unattributed
    tcp_flags: Optional[int]
    stack: str                  # protocol stack, for example eth:ethertype:ip:tcp:tls

    def to_dict(self) -> dict:
        return asdict(self)


def _port(text: str) -> Optional[int]:
    if not text:
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    return value if 0 <= value <= 65535 else None


def _flags(text: str) -> Optional[int]:
    if not text:
        return None
    try:
        return int(text, 16)        # TShark prints flags like 0x00000018
    except ValueError:
        return None


class PacketParser:
    """Turns one captured text line into a PacketRecord. Used by one thread only."""

    def __init__(self, interface: dict):
        self.interface = interface
        self.direction = DirectionClassifier(interface)
        self.parsed = 0
        self.malformed = 0
        self.first_malformed: Optional[str] = None

    def parse(self, line: str) -> Optional[PacketRecord]:
        parts = line.split("\t")
        if len(parts) < 11:
            return self._bad(line)
        if len(parts) < FIELD_COUNT:
            parts += [""] * (FIELD_COUNT - len(parts))

        try:
            timestamp = float(parts[0])
            length = int(parts[10])
        except ValueError:
            return self._bad(line)
        if length <= 0:
            return self._bad(line)

        stack = parts[9]
        tokens = stack.lower().split(":") if stack else []

        layer = network_layer(tokens)
        if layer == "ipv6":
            src, dst = parts[3] or None, parts[4] or None
        elif layer == "ipv4":
            src, dst = parts[1] or None, parts[2] or None
        else:
            src = dst = None            # ARP and other non-IP frames have no IP addresses

        ident = classify(
            tokens,
            (_port(parts[5]), _port(parts[6])),    # tcp.srcport, tcp.dstport
            (_port(parts[7]), _port(parts[8])),    # udp.srcport, udp.dstport
        )

        self.parsed += 1
        return PacketRecord(
            timestamp=timestamp,
            src_ip=src,
            dst_ip=dst,
            src_port=ident.src_port,
            dst_port=ident.dst_port,
            transport=ident.transport,
            protocol=ident.protocol,
            basis=ident.basis,
            encrypted=ident.encrypted,
            length=length,
            direction=self.direction.classify(src, dst),
            tcp_flags=_flags(parts[11]) if ident.transport == "TCP" else None,
            stack=stack[:120],
        )

    def _bad(self, line: str) -> None:
        self.malformed += 1
        if self.first_malformed is None:
            self.first_malformed = line[:200]
        return None

    def stats(self) -> dict:
        return {
            "parsed": self.parsed,
            "malformed": self.malformed,
            "local_addresses": self.direction.local.describe(),
        }