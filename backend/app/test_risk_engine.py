# ==========================================
# NETSHIELD AI - RISK ENGINE TEST
# ==========================================

import json

from .risk_engine import assess_risk


def run_tests():

    test_cases = [
        {
            "name": "Normal Traffic",
            "attack_type": "Benign",
            "confidence": 0.99,
            "is_anomaly": False
        },
        {
            "name": "Suspicious Traffic",
            "attack_type": "Benign",
            "confidence": 0.99,
            "is_anomaly": True
        },
        {
            "name": "FTP Brute Force",
            "attack_type": "FTP-BruteForce",
            "confidence": 0.94,
            "is_anomaly": False
        },
        {
            "name": "SSH Brute Force",
            "attack_type": "SSH-Bruteforce",
            "confidence": 1.0,
            "is_anomaly": True
        },
        {
            "name": "Repeated Critical Asset Attack",
            "attack_type": "SSH-Bruteforce",
            "confidence": 0.98,
            "is_anomaly": True,
            "occurrence_count": 10,
            "asset_criticality": "CRITICAL"
        }
    ]

    expected_scores = [
        0,
        25,
        59,
        70,
        100
    ]

    print("=" * 65)
    print("NETSHIELD AI - SECURITY RISK ENGINE TEST")
    print("=" * 65)

    for case, expected in zip(
        test_cases,
        expected_scores
    ):

        name = case.pop("name")

        result = assess_risk(**case)

        assert result["risk_score"] == expected, (
            f"Unexpected risk score for {name}"
        )

        print("\n" + "=" * 65)
        print(name)
        print("=" * 65)

        print(
            json.dumps(result, indent=4)
        )

    # Invalid confidence validation
    try:
        assess_risk("SSH-Bruteforce", confidence=1.5)
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Invalid confidence was accepted."
        )

    print("\n" + "=" * 65)
    print("ALL RISK ENGINE TESTS PASSED")
    print("=" * 65)


if __name__ == "__main__":

    run_tests()