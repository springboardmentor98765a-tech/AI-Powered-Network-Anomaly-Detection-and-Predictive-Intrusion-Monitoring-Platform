import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Optional

import psutil

from app.config import settings

# Hide the console window TShark would otherwise open on Windows
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

CACHE_SECONDS = 10

# Interfaces TShark lists that are not real network adapters
EXTCAP_HINTS = ("dump", "randpkt", "dpauxmon", "sdjournal")
BLOCKED_IDS = {"any", "nflog", "nfqueue"}          # "any" would mix every interface together
BLOCKED_PREFIXES = ("dbus", "bluetooth-monitor", "usbmon")

# Name fragments that suggest a VPN, virtual adapter or container bridge.
# Used only for a warning in the UI. It never blocks anything.
VIRTUAL_HINTS = (
    "vpn", "tun", "tap", "wg", "utun", "ppp", "veth", "docker", "br-", "vmnet",
    "vmware", "vethernet", "virtual", "tailscale", "zerotier", "hyper-v",
    "local area connection*", "bluetooth",
)

# "1. \Device\NPF_{...} (Wi-Fi)"  ->  index, device, description
_IFACE_LINE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")

_cache = {"at": 0.0, "data": []}
_cache_lock = threading.Lock()
_version_cache: Optional[str] = None


class CaptureError(Exception):
    """A capture problem with a short code that the API and the UI can show."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def classify_error(text: str) -> CaptureError:
    """Turn TShark's error text into a clear, user-friendly error."""
    low = (text or "").lower()

    if any(w in low for w in (
        "access is denied", "permission denied", "don't have permission",
        "do not have permission", "operation not permitted",
    )):
        return CaptureError(
            "permission_denied",
            "Permission denied. Run the backend as Administrator (Windows) "
            "or with root / packet-capture rights (Linux, Mac).",
        )
    if any(w in low for w in (
        "npcap", "wpcap", "winpcap", "no interfaces on which a capture can be done",
    )):
        return CaptureError(
            "driver_missing",
            "The packet capture driver was not found. Install Wireshark with Npcap.",
        )
    if any(w in low for w in (
        "no such device", "cannot find the device", "no interface with",
        "does not exist", "doesn't exist",
    )):
        return CaptureError("invalid_interface", "The network interface could not be opened.")

    detail = (text or "").strip()
    if not detail:
        return CaptureError("capture_failed", "TShark stopped without giving a reason.")
    return CaptureError("capture_failed", f"Capture failed: {detail[:300]}")


# ---------------- finding TShark ----------------

def find_tshark() -> Optional[str]:
    candidates = []
    if settings.TSHARK_PATH:
        candidates.append(settings.TSHARK_PATH)

    found = shutil.which("tshark")
    if found:
        candidates.append(found)

    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), r"C:\Program Files"):
            if base:
                candidates.append(os.path.join(base, "Wireshark", "tshark.exe"))
    elif sys.platform == "darwin":
        candidates.append("/Applications/Wireshark.app/Contents/MacOS/tshark")
    else:
        candidates += ["/usr/bin/tshark", "/usr/local/bin/tshark"]

    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def require_tshark() -> str:
    path = find_tshark()
    if path is None:
        raise CaptureError(
            "tshark_missing",
            "TShark was not found. Install Wireshark with the TShark component, "
            "or set TSHARK_PATH in the .env file.",
        )
    return path


def tshark_version() -> str:
    global _version_cache
    if _version_cache:
        return _version_cache
    path = require_tshark()
    try:
        out = subprocess.run(
            [path, "--version"], capture_output=True, encoding="utf-8",
            errors="replace", timeout=10, creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CaptureError("tshark_failed", f"TShark could not be run: {exc}") from exc
    first_line = (out.stdout or "").strip().splitlines()
    _version_cache = first_line[0].strip() if first_line else "unknown version"
    return _version_cache


# ---------------- interfaces ----------------

def _allowed_names() -> set[str]:
    raw = settings.MONITOR_ALLOWED_INTERFACES or ""
    return {n.strip().casefold() for n in raw.split(",") if n.strip()}


def _build_entries() -> list[dict]:
    path = require_tshark()
    try:
        proc = subprocess.run(
            [path, "-D"], capture_output=True, encoding="utf-8",
            errors="replace", timeout=15, creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptureError("tshark_failed", "TShark took too long to list the interfaces.") from exc
    except OSError as exc:
        raise CaptureError("tshark_failed", f"TShark could not be run: {exc}") from exc

    if proc.returncode != 0 and not (proc.stdout or "").strip():
        raise classify_error(proc.stderr)

    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    allowed = _allowed_names()
    entries = []

    for line in (proc.stdout or "").splitlines():
        match = _IFACE_LINE.match(line)
        if not match:
            continue
        index = int(match.group(1))
        device = match.group(2)
        description = (match.group(3) or "").strip()

        low_id = device.lower()
        if low_id in BLOCKED_IDS or low_id.startswith(BLOCKED_PREFIXES):
            continue
        if any(h in low_id for h in EXTCAP_HINTS):
            continue

        name = description or device
        if allowed and name.casefold() not in allowed and device.casefold() not in allowed:
            continue

        ipv4: list[str] = []
        ipv6: list[str] = []
        for addr in addrs.get(name, []):
            if addr.family == socket.AF_INET:
                ipv4.append(addr.address)
            elif addr.family == socket.AF_INET6:
                ipv6.append(addr.address.split("%")[0])  # remove the scope suffix

        st = stats.get(name)
        is_up = bool(st.isup) if st is not None else None   # None = unknown

        low_name = name.lower()
        is_loopback = "loopback" in low_name or "loopback" in low_id or low_id == "lo" or low_id.startswith("lo0")
        if is_loopback and not (ipv4 or ipv6):
            ipv4, ipv6 = ["127.0.0.1"], ["::1"]

        entries.append(
            {
                "id": device,
                "name": name,
                "index": index,
                "is_up": is_up,
                "speed_mbps": st.speed if st is not None else None,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "is_loopback": is_loopback,
                "looks_virtual": any(h in low_name for h in VIRTUAL_HINTS),
            }
        )

    # Connected, real adapters first
    entries.sort(key=lambda i: (i["is_up"] is False, i["is_loopback"], i["looks_virtual"], i["name"].lower()))
    return entries


def list_interfaces(force: bool = False) -> list[dict]:
    """Interfaces TShark reports that are allowed for capture (cached for a few seconds)."""
    with _cache_lock:
        fresh = (time.time() - _cache["at"]) < CACHE_SECONDS
        if force or not fresh or not _cache["data"]:
            _cache["data"] = _build_entries()
            _cache["at"] = time.time()
        return [dict(i) for i in _cache["data"]]


def get_interface(interface_id: str) -> Optional[dict]:
    """Exact-ID lookup. Only IDs TShark reported can ever reach a capture command."""
    for item in list_interfaces():
        if item["id"] == interface_id:
            return item
    return None


def resolve_interface(text: str) -> Optional[dict]:
    """Find an interface by ID, exact name (any capitalization), or list number. Used by the test script."""
    text = (text or "").strip()
    for item in list_interfaces():
        if text == item["id"] or text.casefold() == item["name"].casefold() or text == str(item["index"]):
            return item
    return None