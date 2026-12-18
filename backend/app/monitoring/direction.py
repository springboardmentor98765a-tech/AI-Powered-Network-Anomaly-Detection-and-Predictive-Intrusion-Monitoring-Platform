import ipaddress
import socket
import time
from functools import lru_cache
from typing import Optional

import psutil

REFRESH_SECONDS = 30
BROADCAST_ALL = ipaddress.ip_address("255.255.255.255")


@lru_cache(maxsize=8192)
def parse_ip(text: str):
    """Turn text into an IP address object (cached, because packets repeat addresses)."""
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


class LocalAddresses:
    """All IPv4 and IPv6 addresses of the selected interface, kept up to date."""

    def __init__(self, interface: dict):
        self.interface = interface
        self.is_loopback_interface = bool(interface.get("is_loopback"))
        self.addresses: set = set()
        self.broadcasts: set = {BROADCAST_ALL}
        self._loaded_at = 0.0
        self.refresh()

    def refresh(self) -> None:
        addresses: set = set()
        broadcasts: set = {BROADCAST_ALL}

        try:
            entries = psutil.net_if_addrs().get(self.interface["name"], [])
        except (psutil.Error, OSError):
            entries = []

        for entry in entries:
            if entry.family == socket.AF_INET:
                ip = parse_ip(entry.address)
                if ip is not None:
                    addresses.add(ip)
                if entry.netmask:
                    try:
                        network = ipaddress.ip_network(f"{entry.address}/{entry.netmask}", strict=False)
                        broadcasts.add(network.broadcast_address)   # for example 192.168.1.255
                    except ValueError:
                        pass
            elif entry.family == socket.AF_INET6:
                ip = parse_ip(entry.address.split("%")[0])           # remove the scope suffix
                if ip is not None:
                    addresses.add(ip)

        # Also use the addresses found when the interface list was built
        for text in list(self.interface.get("ipv4", [])) + list(self.interface.get("ipv6", [])):
            ip = parse_ip(text)
            if ip is not None:
                addresses.add(ip)

        self.addresses = addresses          # replaced in one step, so readers never see a half-built set
        self.broadcasts = broadcasts
        self._loaded_at = time.time()

    def is_stale(self) -> bool:
        return (time.time() - self._loaded_at) > REFRESH_SECONDS

    def describe(self) -> list[str]:
        return sorted(str(a) for a in self.addresses)


class DirectionClassifier:
    """
    outgoing             source is one of our addresses
    incoming             destination is one of our addresses
    local                both ends are this computer (or the interface is a loopback)
    broadcast_multicast  sent to everyone or to a group, by another device
    link_layer           no IP address at all (for example ARP)
    unattributed         anything else, counted so nothing is hidden
    """

    def __init__(self, interface: dict):
        self.local = LocalAddresses(interface)

    def classify(self, src: Optional[str], dst: Optional[str]) -> str:
        if self.local.is_loopback_interface:
            return "local"                   # everything on a loopback adapter stays inside this computer
        if src is None or dst is None:
            return "link_layer"

        if self.local.is_stale():
            self.local.refresh()

        s = parse_ip(src)
        d = parse_ip(dst)
        if s is None or d is None:
            return "unattributed"

        addresses = self.local.addresses
        s_local = s in addresses
        d_local = d in addresses

        if (s.is_loopback and d.is_loopback) or (s_local and d_local):
            return "local"
        if s_local:
            return "outgoing"                # includes our own multicast and broadcast sends
        if d_local:
            return "incoming"
        if d.is_multicast or d in self.local.broadcasts:
            return "broadcast_multicast"
        return "unattributed"