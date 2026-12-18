import os
import threading
import time
from datetime import datetime, timezone
from typing import Optional

import psutil

MIN_SAMPLE_SECONDS = 1.0      # readings closer together than this reuse the previous rate

_DISK_ROOT = os.path.abspath(os.sep)     # the drive this program runs on, for example C:\
_lock = threading.Lock()
_state: dict = {}             # name -> (time, bytes_sent, bytes_recv, send_bps, recv_bps)

# The first CPU reading after startup is always 0.0, so take one now and ignore it.
psutil.cpu_percent(interval=None)


def _rates(key: str, sent: int, recv: int, now: float) -> tuple[float, float]:
    """Bits per second since the previous reading."""
    with _lock:
        previous = _state.get(key)
        if previous is None:
            _state[key] = (now, sent, recv, 0.0, 0.0)
            return 0.0, 0.0
        t, prev_sent, prev_recv, send_bps, recv_bps = previous
        elapsed = now - t
        if elapsed < MIN_SAMPLE_SECONDS:
            return send_bps, recv_bps
        delta_sent, delta_recv = sent - prev_sent, recv - prev_recv
        if delta_sent < 0 or delta_recv < 0:       # the counters were reset (an adapter restarted)
            send_bps = recv_bps = 0.0
        else:
            send_bps = delta_sent * 8 / elapsed
            recv_bps = delta_recv * 8 / elapsed
        _state[key] = (now, sent, recv, send_bps, recv_bps)
        return send_bps, recv_bps


def _network_block(counters, key: str, now: float) -> dict:
    send_bps, recv_bps = _rates(key, counters.bytes_sent, counters.bytes_recv, now)
    return {
        "bytes_sent": int(counters.bytes_sent),
        "bytes_recv": int(counters.bytes_recv),
        "packets_sent": int(counters.packets_sent),
        "packets_recv": int(counters.packets_recv),
        "errors": int(counters.errin + counters.errout),
        "drops": int(counters.dropin + counters.dropout),
        "send_bps": send_bps,
        "recv_bps": recv_bps,
    }


def read(interface_name: Optional[str] = None) -> dict:
    now = time.time()
    memory = psutil.virtual_memory()

    try:
        usage = psutil.disk_usage(_DISK_ROOT)
        disk = {"path": _DISK_ROOT, "total": int(usage.total), "used": int(usage.used), "percent": float(usage.percent)}
    except OSError:
        disk = None

    host = psutil.net_io_counters()
    network = _network_block(host, "host", now) if host is not None else None

    interface = None
    if interface_name:
        per_nic = psutil.net_io_counters(pernic=True)
        if interface_name in per_nic:
            interface = {"name": interface_name, **_network_block(per_nic[interface_name], "nic:" + interface_name, now)}

    process = psutil.Process()
    return {
        "sampled_at": datetime.now(timezone.utc),
        "cpu": {"percent": float(psutil.cpu_percent(interval=None)), "cores": psutil.cpu_count(logical=True)},
        "memory": {
            "total": int(memory.total),
            "used": int(memory.total - memory.available),
            "percent": float(memory.percent),
        },
        "disk": disk,
        "network": network,
        "interface": interface,
        "process": {"memory_rss": int(process.memory_info().rss), "threads": process.num_threads()},
    }