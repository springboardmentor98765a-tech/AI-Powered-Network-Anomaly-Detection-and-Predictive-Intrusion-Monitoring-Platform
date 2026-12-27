"""Unit and API Integration Tests for NetShield AI (Milestones 1-3)."""

from __future__ import annotations

import struct
import sys
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
for p in (str(BACKEND_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.database import SessionLocal
from app.main import app
from app.models import Role, User, UserRole
from app.utils.security import hash_password
from network_sensor.feature_extractor import flow_to_feature_dict
from network_sensor.flow_extractor import _parse_classic_pcap_bytes, aggregate_packets_to_flows

client = TestClient(app)


def _create_test_pcap_bytes() -> bytes:
    """Build a minimal valid Ethernet+IPv4+TCP libpcap byte stream (no payload stored)."""
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        bytes([192, 168, 1, 50]),
        bytes([10, 0, 0, 10]),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 22, 1, 0, 0x50, 0x02, 8192, 0, 0)
    frame = eth + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1700000000, 1000, len(frame), len(frame))
    return global_hdr + pkt_hdr + frame


def _ensure_test_admin_headers() -> dict[str, str]:
    suffix = uuid.uuid4().hex[:8]
    username = f"adm_{suffix}"
    password = "AdminStrongPassword!234"
    db = SessionLocal()
    try:
        role = db.query(Role).filter(Role.role_name == "Administrator").first()
        user = User(
            full_name="Test Admin",
            username=username,
            email=f"{username}@example.com",
            password_hash=hash_password(password),
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(UserRole(user_id=user.id, role_id=role.id))
        db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"identifier": username, "password": password})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_health_and_home():
    r1 = client.get("/health")
    assert r1.status_code == 200
    assert r1.json()["status"] == "healthy"

    r2 = client.get("/")
    assert r2.status_code == 200
    assert "NetShield AI" in r2.json()["message"]


def test_pcap_parser_and_feature_extractor():
    raw = _create_test_pcap_bytes()
    packets = _parse_classic_pcap_bytes(raw)
    assert len(packets) == 1
    assert packets[0].src_ip == "192.168.1.50"
    assert packets[0].dst_ip == "10.0.0.10"
    assert packets[0].dst_port == 22

    flows, stats = aggregate_packets_to_flows(packets)
    assert stats["total_packets"] == 1
    assert len(flows) == 1
    feat_dict = flow_to_feature_dict(flows[0])
    assert feat_dict["features"]["Destination Port"] == 22
    assert feat_dict["features"]["SYN Flag Count"] == 1


def test_register_login_and_rbac():
    suffix = uuid.uuid4().hex[:8]
    username = f"viewer_{suffix}"
    email = f"{username}@example.com"
    password = "StrongPassword!234"

    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Test Viewer",
            "username": username,
            "email": email,
            "password": password,
        },
    )
    assert reg.status_code == 201
    assert "VIEWER" in reg.json()["roles"]

    login = client.post("/api/auth/login", json={"identifier": username, "password": password})
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == username

    assert client.get("/api/network/status", headers=headers).status_code == 200
    assert client.post("/api/network/start", json={"mode": "DEMO"}, headers=headers).status_code == 403


def test_end_to_end_milestone1_to_3_workflow():
    headers = _ensure_test_admin_headers()

    # 1. Interfaces & Status
    assert client.get("/api/network/interfaces", headers=headers).status_code == 200

    # 2. PCAP Upload Analysis (Live Mode)
    pcap_bytes = _create_test_pcap_bytes()
    pcap_res = client.post(
        "/api/network/pcap/analyze",
        files={"file": ("sample_test.pcap", pcap_bytes, "application/octet-stream")},
        headers=headers,
    )
    assert pcap_res.status_code == 200
    assert pcap_res.json()["flows_ingested"] == 1

    # 3. Anomaly Detection Scan
    anom_res = client.post(
        "/api/detection/analyze",
        json={
            "source_ip": "198.51.100.88",
            "dest_ip": "10.0.0.12",
            "src_port": 45123,
            "dst_port": 22,
            "protocol": "TCP",
            "packet_count": 200,
            "byte_count": 16000,
            "duration_ms": 10.0,
            "mode": "DEMO",
            "persist": True,
            "features": {"SYN Flag Count": 15, "ACK Flag Count": 0},
        },
        headers=headers,
    )
    assert anom_res.status_code == 200
    assert anom_res.json()["classification"] in ("SUSPICIOUS", "ANOMALOUS")

    # 4. Intrusion Prediction + Auto Alert Creation
    pred_res = client.post(
        "/api/detection/predict",
        json={
            "source_ip": "198.51.100.99",
            "dest_ip": "10.0.0.20",
            "src_port": 55111,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_count": 300,
            "byte_count": 300000,
            "duration_ms": 8.0,
            "mode": "DEMO",
            "persist": True,
            "create_alert_on_attack": True,
            "features": {"SYN Flag Count": 20, "ACK Flag Count": 0},
        },
        headers=headers,
    )
    assert pred_res.status_code == 200
    pred_data = pred_res.json()
    assert pred_data["predicted_class"] in ("BENIGN", "ATTACK")

    # 5. Alerts & Incident Escalation
    alerts_res = client.get("/api/alerts", headers=headers)
    assert alerts_res.status_code == 200
    items = alerts_res.json()["items"]
    assert len(items) >= 1
    alert_id = items[0]["id"]

    upd_alert = client.patch(
        f"/api/alerts/{alert_id}",
        json={"status": "INVESTIGATING"},
        headers=headers,
    )
    assert upd_alert.status_code == 200
    assert upd_alert.json()["status"] == "INVESTIGATING"

    inc_res = client.post(
        "/api/incidents",
        json={"alert_id": alert_id, "notes": "Automated integration test triage"},
        headers=headers,
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]

    upd_inc = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "RESOLVED", "notes": "Mitigated"},
        headers=headers,
    )
    assert upd_inc.status_code == 200
    assert upd_inc.json()["status"] == "RESOLVED"

    # 6. Analytics Endpoints
    assert client.get("/api/analytics/overview", headers=headers).status_code == 200
    assert client.get("/api/analytics/traffic", headers=headers).status_code == 200
    assert client.get("/api/analytics/attacks", headers=headers).status_code == 200
    assert client.get("/api/analytics/protocols", headers=headers).status_code == 200

    # 7. Models & Reports (JSON, CSV, PDF)
    assert client.get("/api/models/metrics", headers=headers).status_code == 200
    assert client.get("/api/reports", headers=headers).status_code == 200

    csv_rep = client.post("/api/reports/generate", json={"format": "csv", "days": 30}, headers=headers)
    assert csv_rep.status_code == 200
    assert b"NetShield AI Security Intelligence Report" in csv_rep.content

    pdf_rep = client.post("/api/reports/generate", json={"format": "pdf", "days": 30}, headers=headers)
    assert pdf_rep.status_code == 200
    assert pdf_rep.content.startswith(b"%PDF-1.4")
