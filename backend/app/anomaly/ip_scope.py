import ipaddress
from typing import Optional


def _parse(ip: Optional[str]):
    if not ip:
        return None
    try:
        return ipaddress.ip_address(ip.strip().split("%")[0])  # drop IPv6 zone like %12
    except ValueError:
        return None


def classify_scope(ip: Optional[str]) -> str:
    """private | public | link_local | loopback | multicast | other"""
    addr = _parse(ip)
    if addr is None:
        return "other"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link_local"
    if addr.is_unspecified or str(addr) == "255.255.255.255":
        return "other"
    if addr.is_global:
        return "public"
    if addr.is_private:
        return "private"
    return "other"


def is_trackable(ip: Optional[str]) -> bool:
    """
    Should this address count as a 'host' for new-IP detection?
    Multicast, loopback, broadcast and 0.0.0.0 are protocol noise, not new devices.
    """
    return classify_scope(ip) in ("private", "public", "link_local")