from .ml_alert_policy import evaluate_ml_alert


def run_tests():

    print("=" * 65)
    print("NETSHIELD AI - ML ALERT POLICY TEST")
    print("=" * 65)

    test_cases = [
        (
            "Normal Traffic",
            "Benign",
            0.99,
            False,
            "NORMAL",
            False,
            0,
            "P4"
        ),
        (
            "Suspicious Traffic",
            "Benign",
            0.99,
            True,
            "SUSPICIOUS",
            True,
            25,
            "P3"
        ),
        (
            "FTP Brute Force",
            "FTP-BruteForce",
            0.94,
            False,
            "KNOWN_ATTACK",
            True,
            59,
            "P2"
        ),
        (
            "SSH Brute Force",
            "SSH-Bruteforce",
            1.0,
            True,
            "KNOWN_ATTACK",
            True,
            70,
            "P2"
        )
    ]

    for case in test_cases:

        (
            name,
            attack_type,
            confidence,
            is_anomaly,
            classification,
            expected_alert,
            expected_score,
            expected_priority
        ) = case

        prediction = {
            "random_forest": {
                "predicted_class": attack_type,
                "confidence": confidence
            },
            "isolation_forest": {
                "is_anomaly": is_anomaly
            },
            "assessment": {
                "classification": classification,
                "requires_review": expected_alert
            }
        }

        result = evaluate_ml_alert(prediction)

        assert (
            result["should_generate_alert"]
            == expected_alert
        )

        assert (
            result["risk_score"]
            == expected_score
        )

        assert (
            result["priority"]
            == expected_priority
        )

        print("\n" + "-" * 65)

        print("Test:", name)

        print(
            "Generate Alert:",
            result["should_generate_alert"]
        )

        print("Risk Score:", result["risk_score"])

        print("Risk Level:", result["risk_level"])

        print("Priority:", result["priority"])

        print("Reason:", result["reason"])

        print("Result: PASSED")

    print("\n" + "=" * 65)

    print("ALL ML ALERT POLICY TESTS PASSED")

    print("=" * 65)


if __name__ == "__main__":

    run_tests()