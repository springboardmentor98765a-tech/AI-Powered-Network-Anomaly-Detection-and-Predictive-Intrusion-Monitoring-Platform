# ==========================================
# NETSHIELD AI - RISK SERVICE TEST
# ==========================================

from datetime import datetime, timezone, timedelta

from .models import (
    SecurityAlert,
    AlertSource,
    AlertSeverity,
    AlertStatus
)

from .risk_service import apply_alert_risk

import json


def run_test():

    print("=" * 65)
    print("NETSHIELD AI - RISK SERVICE TEST")
    print("=" * 65)

    created_at = datetime.now(timezone.utc)

    alert = SecurityAlert(
        source=AlertSource.HISTORICAL,
        source_reference="RISK-SERVICE-TEST",
        attack_type="SSH-Bruteforce",
        severity=AlertSeverity.HIGH,
        status=AlertStatus.NEW,
        confidence_score=None,
        is_anomaly=None,
        occurrence_count=1,
        asset_criticality="UNKNOWN",
        created_at=created_at
    )

    result = apply_alert_risk(alert)

    assert alert.risk_score == 50

    assert alert.risk_level == "HIGH"

    assert alert.priority == "P2"

    assert alert.risk_policy_version == "1.0.0"

    assert alert.response_due_at == (
        created_at + timedelta(minutes=60)
    )

    assert alert.is_anomaly is None

    assert alert.confidence_score is None

    assert (
        alert.risk_factors["anomaly_evidence_available"]
        is False
    )

    original_deadline = alert.response_due_at

    apply_alert_risk(alert)

    assert alert.response_due_at == original_deadline

    print("\nRisk assessment result:")

    print(json.dumps(result, indent=4))

    print("\nStored alert fields:")

    print("Risk Score:", alert.risk_score)

    print("Risk Level:", alert.risk_level)

    print("Priority:", alert.priority)

    print("Policy Version:", alert.risk_policy_version)

    print("Created At:", alert.created_at)

    print("Response Due At:", alert.response_due_at)

    print("\n" + "=" * 65)

    print("ALL RISK SERVICE TESTS PASSED")

    print("=" * 65)


if __name__ == "__main__":

    run_test()