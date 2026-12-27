"""Security Intelligence Report Service (JSON, CSV, and pure-Python PDF export)."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.models import (
    AnomalyDetection,
    Incident,
    MLModel,
    ModelMetric,
    NetworkFlow,
    PacketStatistic,
    SecurityAlert,
)


def build_security_report(
    db: Session,
    days: int = 30,
    attack_category: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble full threat intelligence & operational security report from PostgreSQL/ORM."""
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)

    flow_q = db.query(NetworkFlow).filter(NetworkFlow.captured_at >= since)
    stat_q = db.query(PacketStatistic).filter(PacketStatistic.recorded_at >= since)
    anom_q = db.query(AnomalyDetection).filter(AnomalyDetection.detected_at >= since)
    alert_q = db.query(SecurityAlert).filter(SecurityAlert.created_at >= since)

    if attack_category and attack_category != "ALL":
        alert_q = alert_q.filter(SecurityAlert.attack_category == attack_category)

    total_packets = int(
        stat_q.with_entities(func.coalesce(func.sum(PacketStatistic.total_packets), 0)).scalar() or 0
    )
    total_flows = flow_q.count()
    total_anomalies = anom_q.filter(AnomalyDetection.classification != "NORMAL").count()
    total_alerts = alert_q.count()

    cat_rows = (
        alert_q.with_entities(SecurityAlert.attack_category, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.attack_category)
        .order_by(desc(func.count(SecurityAlert.id)))
        .all()
    )
    category_breakdown = [{"category": c, "count": int(cnt)} for c, cnt in cat_rows]

    sev_rows = (
        alert_q.with_entities(SecurityAlert.severity, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity)
        .all()
    )
    severity_distribution = {sev: int(cnt) for sev, cnt in sev_rows}

    models_out: List[Dict[str, Any]] = []
    for m in db.query(MLModel).all():
        metric = db.query(ModelMetric).filter(ModelMetric.model_id == m.id).first()
        if metric:
            models_out.append(
                {
                    "model_name": m.model_name,
                    "accuracy": metric.accuracy,
                    "precision": metric.precision,
                    "recall": metric.recall,
                    "f1_score": metric.f1_score,
                    "false_positive_rate": metric.false_positive_rate,
                }
            )

    incidents = db.query(Incident).order_by(desc(Incident.created_at)).limit(25).all()
    incident_history = [
        {
            "id": inc.id,
            "title": inc.title,
            "status": inc.status,
            "alert_id": inc.alert_id,
            "notes": inc.notes,
            "created_at": inc.created_at.isoformat() if inc.created_at else None,
        }
        for inc in incidents
    ]

    recommendations = _generate_recommendations(category_breakdown, severity_distribution, total_anomalies)

    return {
        "generated_at": now.isoformat(),
        "monitoring_period": {
            "days": days,
            "from": since.isoformat(),
            "to": now.isoformat(),
            "filter_attack_category": attack_category or "ALL",
        },
        "traffic_statistics": {
            "total_packets_analyzed": total_packets,
            "total_flows": total_flows,
            "anomalies_and_suspicious": total_anomalies,
            "total_security_alerts": total_alerts,
        },
        "attack_category_breakdown": category_breakdown,
        "threat_severity_distribution": severity_distribution,
        "model_performance": models_out,
        "incident_history": incident_history,
        "security_recommendations": recommendations,
    }


def _generate_recommendations(
    categories: List[Dict[str, Any]],
    severities: Dict[str, int],
    total_anomalies: int,
) -> List[str]:
    recs: List[str] = []
    top_names = {c["category"].upper() for c in categories}
    if severities.get("CRITICAL", 0) > 0:
        recs.append(
            "Prioritize triage of CRITICAL alerts in Incident Management and isolate recurring source IPs at the perimeter firewall."
        )
    if "PORTSCAN" in top_names:
        recs.append(
            "PortScan patterns detected: tighten host-based firewall rules, close unused ports, and enable connection rate-limiting."
        )
    if "DOS" in top_names or "DDOS" in top_names:
        recs.append(
            "DoS/DDoS signatures observed: configure SYN cookies, upstream traffic scrubbing, and per-IP burst thresholds."
        )
    if "SSH-PATATOR" in top_names or "FTP-PATATOR" in top_names:
        recs.append(
            "Credential brute-force activity detected: enforce key-based SSH authentication, disable legacy FTP, and enable fail2ban lockouts."
        )
    if "WEB ATTACK" in top_names:
        recs.append(
            "Web Attack patterns flagged: audit WAF rules, enforce parameterized queries, and inspect web application access logs."
        )
    if total_anomalies == 0:
        recs.append(
            "No anomalous activity recorded during this window. Maintain continuous TShark sensor monitoring and periodic model validation."
        )
    recs.append(
        "Note: NetShield AI provides AI-assisted security screening and risk assessment; verify high-severity alerts with SOC packet triage."
    )
    return recs


def export_report_csv(report: Dict[str, Any]) -> bytes:
    """Serialize security report into clean UTF-8 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["NetShield AI Security Intelligence Report"])
    writer.writerow(["Generated At", report["generated_at"]])
    writer.writerow(["Monitoring Period (Days)", report["monitoring_period"]["days"]])
    writer.writerow([])

    writer.writerow(["Traffic Statistics", "Value"])
    for k, v in report["traffic_statistics"].items():
        writer.writerow([k, v])
    writer.writerow([])

    writer.writerow(["Attack Category Breakdown", "Count"])
    for row in report["attack_category_breakdown"]:
        writer.writerow([row["category"], row["count"]])
    writer.writerow([])

    writer.writerow(["Severity", "Count"])
    for sev, cnt in report["threat_severity_distribution"].items():
        writer.writerow([sev, cnt])
    writer.writerow([])

    writer.writerow(["Model", "Accuracy", "Precision", "Recall", "F1-Score", "False Positive Rate"])
    for m in report["model_performance"]:
        writer.writerow([
            m["model_name"],
            m["accuracy"],
            m["precision"],
            m["recall"],
            m["f1_score"],
            m["false_positive_rate"],
        ])
    writer.writerow([])

    writer.writerow(["Incident ID", "Title", "Status", "Alert ID", "Created At", "Notes"])
    for inc in report["incident_history"]:
        writer.writerow([
            inc["id"],
            inc["title"],
            inc["status"],
            inc["alert_id"],
            inc["created_at"],
            inc["notes"] or "",
        ])
    writer.writerow([])

    writer.writerow(["Security Recommendations"])
    for rec in report["security_recommendations"]:
        writer.writerow([rec])

    return buf.getvalue().encode("utf-8")


def export_report_pdf(report: Dict[str, Any]) -> bytes:
    """Generate a valid single/multi-page PDF 1.4 document with zero external C dependencies."""
    lines: List[str] = [
        "NETSHIELD AI - SECURITY INTELLIGENCE REPORT",
        f"Generated: {report['generated_at']}",
        f"Period: Last {report['monitoring_period']['days']} days (Category: {report['monitoring_period']['filter_attack_category']})",
        "------------------------------------------------------------------------",
        "TRAFFIC & DETECTION SUMMARY",
        f"  Total Packets Analyzed : {report['traffic_statistics']['total_packets_analyzed']}",
        f"  Total Network Flows    : {report['traffic_statistics']['total_flows']}",
        f"  Anomalies/Suspicious   : {report['traffic_statistics']['anomalies_and_suspicious']}",
        f"  Security Alerts        : {report['traffic_statistics']['total_security_alerts']}",
        "",
        "ATTACK CATEGORY BREAKDOWN",
    ]
    if report["attack_category_breakdown"]:
        for row in report["attack_category_breakdown"][:12]:
            lines.append(f"  - {row['category']}: {row['count']}")
    else:
        lines.append("  - None recorded")

    lines.append("")
    lines.append("THREAT SEVERITY DISTRIBUTION")
    for sev, cnt in report["threat_severity_distribution"].items():
        lines.append(f"  - {sev}: {cnt}")

    lines.append("")
    lines.append("MODEL PERFORMANCE BENCHMARKS")
    for m in report["model_performance"][:8]:
        lines.append(
            f"  - {m['model_name']}: Acc={m['accuracy']*100:.2f}% | Rec={m['recall']*100:.2f}% | F1={m['f1_score']*100:.2f}% | FPR={m['false_positive_rate']*100:.2f}%"
        )

    lines.append("")
    lines.append("RECENT INCIDENT HISTORY")
    if report["incident_history"]:
        for inc in report["incident_history"][:8]:
            lines.append(f"  - [#{inc['id']} {inc['status']}] {inc['title'][:65]}")
    else:
        lines.append("  - No incidents logged")

    lines.append("")
    lines.append("SECURITY RECOMMENDATIONS")
    for rec in report["security_recommendations"]:
        # Wrap long recommendation lines to ~84 chars
        while len(rec) > 84:
            split_at = rec.rfind(" ", 0, 84)
            if split_at <= 0:
                split_at = 84
            lines.append("  * " + rec[:split_at])
            rec = "    " + rec[split_at:].lstrip()
        lines.append("  * " + rec)

    def _pdf_escape(s: str) -> str:
        safe = s.encode("latin-1", "replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    # Build PDF pages (48 lines per page)
    page_chunks = [lines[i : i + 48] for i in range(0, len(lines), 48)] or [["Empty Report"]]
    objects: List[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_refs = []
    next_obj_id = 4
    page_objs: List[bytes] = []

    for chunk in page_chunks:
        content_lines = ["BT", "/F1 9.5 Tf", "40 760 Td", "14 TL"]
        for idx, line in enumerate(chunk):
            op = "Tj" if idx == 0 else "T*"
            if idx == 0:
                content_lines.append(f"({_pdf_escape(line)}) Tj")
            else:
                content_lines.append(f"T* ({_pdf_escape(line)}) Tj")
        content_lines.append("ET")
        stream_bytes = "\n".join(content_lines).encode("latin-1")

        page_id = next_obj_id
        content_id = next_obj_id + 1
        next_obj_id += 2
        page_refs.append(f"{page_id} 0 R")

        page_objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )
        page_objs.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    pages_obj = (
        f"2 0 obj\n<< /Type /Pages /Kids [{' '.join(page_refs)}] /Count {len(page_refs)} >>\nendobj\n"
    ).encode("ascii")
    font_obj = b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n"

    all_objs = [objects[0], pages_obj, font_obj] + page_objs
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in all_objs:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(all_objs) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(all_objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
