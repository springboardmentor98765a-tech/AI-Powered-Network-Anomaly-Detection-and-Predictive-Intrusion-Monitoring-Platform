"""Network Interface Discovery and TShark Binary Detection."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore

COMMON_TSHARK_PATHS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "/usr/bin/tshark",
    "/usr/local/bin/tshark",
    "/opt/homebrew/bin/tshark",
]


def find_tshark_binary(explicit_path: str = "") -> Optional[str]:
    """Locate tshark executable if installed on the host."""
    if explicit_path and Path(explicit_path).is_file():
        return explicit_path

    env_path = os.getenv("TSHARK_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path

    in_path = shutil.which("tshark")
    if in_path:
        return in_path

    for candidate in COMMON_TSHARK_PATHS:
        if Path(candidate).is_file():
            return candidate
    return None


def get_local_ip_addresses() -> set[str]:
    """Collect local IPv4 addresses on this host to classify incoming vs outgoing packets."""
    ips = {"127.0.0.1"}
    if psutil is not None:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address:
                    ips.add(addr.address)
    else:
        try:
            ips.add(socket.gethostbyname(socket.gethostname()))
        except OSError:
            pass
    return ips


def list_network_interfaces(explicit_tshark_path: str = "") -> Dict[str, Any]:
    """Return available network interfaces and whether TShark packet capture is available."""
    tshark_bin = find_tshark_binary(explicit_tshark_path)
    interfaces: List[Dict[str, Any]] = []

    if tshark_bin:
        try:
            proc = subprocess.run(
                [tshark_bin, "-D"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    # Format: "1. \Device\NPF_{...} (Ethernet)" or "1. eth0"
                    idx_part, rest = line.split(".", 1)
                    rest = rest.strip()
                    friendly = rest
                    dev_name = rest
                    if "(" in rest and rest.endswith(")"):
                        dev_name = rest[: rest.rfind("(")].strip()
                        friendly = rest[rest.rfind("(") + 1 : -1].strip()
                    interfaces.append(
                        {
                            "index": idx_part.strip(),
                            "name": dev_name,
                            "friendly_name": friendly,
                            "source": "tshark",
                            "is_up": True,
                            "ip_address": None,
                        }
                    )
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    # Enrich or fall back to OS interfaces via psutil (never fabricated)
    if psutil is not None:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        if not interfaces:
            for idx, (if_name, addr_list) in enumerate(addrs.items(), start=1):
                ipv4 = next(
                    (a.address for a in addr_list if a.family == socket.AF_INET),
                    None,
                )
                is_up = bool(stats[if_name].isup) if if_name in stats else False
                interfaces.append(
                    {
                        "index": str(idx),
                        "name": if_name,
                        "friendly_name": if_name,
                        "source": "os_psutil",
                        "is_up": is_up,
                        "ip_address": ipv4,
                    }
                )
        else:
            for iface in interfaces:
                fname = iface["friendly_name"]
                if fname in addrs:
                    iface["ip_address"] = next(
                        (a.address for a in addrs[fname] if a.family == socket.AF_INET),
                        None,
                    )
                if fname in stats:
                    iface["is_up"] = bool(stats[fname].isup)

    return {
        "tshark_available": tshark_bin is not None,
        "tshark_path": tshark_bin,
        "interfaces": interfaces,
    }
