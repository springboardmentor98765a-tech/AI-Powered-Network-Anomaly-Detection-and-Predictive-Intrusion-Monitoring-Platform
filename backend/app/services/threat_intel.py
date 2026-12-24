# NetShield AI — Threat intelligence (IP reputation)
# Developed by Krish | SKK Projects
"""
In real SOCs, 'threat intelligence feeds' are lists of IP addresses known to be bad.
NetShield reads such a list from a CSV file (THREAT_FEED_PATH) with the columns
    ip,tag,country
The project ships without addresses, because a reputation list must be current and come
from a source you trust. The file is read again whenever it changes, without a restart.
"""
import csv
import ipaddress

from app.config import settings

_feed: dict = {"mtime": None, "ips": {}}


def known_bad_ips() -> dict[str, dict]:
    path = settings.THREAT_FEED_PATH
    try:
        mtime = path.stat().st_mtime
    except OSError:  # no feed configured
        return {}
    if _feed["mtime"] != mtime:
        ips = {}
        with path.open(encoding="utf-8-sig", newline="") as file:
            for row in csv.DictReader(file):
                try:
                    ip = str(ipaddress.ip_address((row.get("ip") or "").strip()))
                except ValueError:
                    continue  # skip comments and broken lines
                ips[ip] = {"tag": (row.get("tag") or "Known bad address").strip(),
                           "country": (row.get("country") or "").strip()}
        _feed.update(ips=ips, mtime=mtime)
    return _feed["ips"]


def lookup(ip: str) -> dict | None:
    """Returns reputation info if the IP is on the list, otherwise None."""
    return known_bad_ips().get(ip)
