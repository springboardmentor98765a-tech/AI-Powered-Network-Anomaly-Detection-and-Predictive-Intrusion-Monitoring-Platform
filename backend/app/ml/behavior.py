# NetShield AI — Behavioural analysis (who is acting strangely over time?)
# Developed by Krish | SKK Projects
"""
The classifier judges ONE flow at a time. Some attacks only become clear when you look at
everything a computer did in the last hour: one connection to port 22 is normal, forty of
them are password guessing. This file builds a small behaviour profile per source IP,
compares it with what is typical for the other computers, and explains the verdict.
"""
from dataclasses import dataclass, field


@dataclass
class HostProfile:
    ip: str
    flows: int = 0
    attacks: int = 0
    anomalies: int = 0
    packets: float = 0
    bytes: float = 0
    ports: set = field(default_factory=set)
    targets: dict = field(default_factory=dict)       # destination IP -> flows
    login_flows: int = 0
    max_risk: int = 0
    known_bad: bool = False

    def add(self, dst_ip, dst_port, packets, total_bytes, is_attack, is_anomaly, risk, known_bad) -> None:
        self.flows += 1
        self.attacks += bool(is_attack)
        self.anomalies += bool(is_anomaly)
        self.packets += packets or 0
        self.bytes += total_bytes or 0
        self.ports.add(dst_port)
        self.targets[dst_ip] = self.targets.get(dst_ip, 0) + 1
        self.login_flows += dst_port in LOGIN_PORTS
        self.max_risk = max(self.max_risk, risk or 0)
        self.known_bad |= bool(known_bad)


LOGIN_PORTS = {21, 22, 23, 3389}


def _median(values: list[float]) -> float:
    values = sorted(values)
    middle = len(values) // 2
    if not values:
        return 0.0
    return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2


def describe(host: HostProfile, typical_flows: float, typical_ports: float) -> dict:
    """Score one host from 0 (normal) to 100 and list the reasons in plain words."""
    score, reasons, pattern = 0, [], "Normal activity"
    attack_share = host.attacks / host.flows
    top_target, top_hits = max(host.targets.items(), key=lambda kv: kv[1])

    if host.flows >= 5 and host.flows > 3 * max(typical_flows, 1):
        score += 20
        reasons.append(f"{host.flows} connections, typical host makes {typical_flows:g}")
        pattern = "High activity"
    if host.login_flows >= 5:
        score += 20
        reasons.append(f"{host.login_flows} connections to login ports (SSH, FTP, RDP)")
        pattern = "Repeated login attempts"
    if len(host.ports) >= 8 and len(host.ports) > 3 * max(typical_ports, 1):
        score += 25
        reasons.append(f"touched {len(host.ports)} different ports, typical is {typical_ports:g}")
        pattern = "Port sweeping"
    if host.attacks >= 5 and top_hits / host.flows >= 0.6 and len(host.ports) <= 3 and host.login_flows < 5:
        score += 20
        reasons.append(f"{top_hits} of {host.flows} connections hit one server ({top_target})")
        pattern = "Hammering one target"
    if attack_share > 0:
        score += round(35 * attack_share)
        reasons.append(f"AI marked {host.attacks} of {host.flows} flows as attacks")
        if pattern == "Normal activity":
            pattern = "Isolated attack flows"
    if host.anomalies and host.anomalies / host.flows >= 0.3:
        score += 10
        reasons.append(f"{host.anomalies} flows look unlike normal traffic")
    if host.known_bad:
        score += 15
        reasons.append("address is on the threat-intelligence list")

    return {
        "ip": host.ip, "pattern": pattern, "behavior_score": min(100, score), "flows": host.flows,
        "attack_flows": host.attacks, "distinct_ports": len(host.ports), "distinct_targets": len(host.targets),
        "bytes": round(host.bytes), "max_risk": host.max_risk, "reasons": reasons or ["nothing unusual"],
    }


def analyze_hosts(rows, limit: int = 15) -> dict:
    """`rows`: (src_ip, dst_ip, dst_port, packets, bytes, is_attack, is_anomaly, risk, known_bad)."""
    hosts: dict[str, HostProfile] = {}
    for src_ip, *rest in rows:
        hosts.setdefault(src_ip, HostProfile(src_ip)).add(*rest)
    typical_flows = _median([h.flows for h in hosts.values()])
    typical_ports = _median([len(h.ports) for h in hosts.values()])
    profiles = sorted((describe(h, typical_flows, typical_ports) for h in hosts.values()),
                      key=lambda p: (-p["behavior_score"], -p["flows"]))
    return {
        "hosts_analyzed": len(profiles),
        "suspicious_hosts": sum(p["behavior_score"] >= 50 for p in profiles),
        "baseline": {"typical_flows": typical_flows, "typical_ports": typical_ports},
        "hosts": profiles[:limit],
    }
