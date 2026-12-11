from .incident_risk_engine import assess_incident_risk


def run_tests():

    print("=" * 65)

    print("NETSHIELD AI - INCIDENT RISK ENGINE TEST")

    print("=" * 65)

    test_cases = [
        (
            "LOW RISK",
            [10, 20],
            20,
            "LOW",
            "P4"
        ),
        (
            "MEDIUM RISK",
            [25, 40],
            40,
            "MEDIUM",
            "P3"
        ),
        (
            "HIGH RISK",
            [25, 50, 70],
            70,
            "HIGH",
            "P2"
        ),
        (
            "CRITICAL RISK",
            [25, 50, 76],
            76,
            "CRITICAL",
            "P1"
        ),
        (
            "MULTIPLE CRITICAL ALERTS",
            [60, 80, 95],
            95,
            "CRITICAL",
            "P1"
        ),
        (
            "NO LINKED ALERTS",
            [],
            None,
            None,
            None
        ),
        (
            "UNASSESSED ALERTS",
            [None, None],
            None,
            None,
            None
        ),
        (
            "PARTIALLY ASSESSED INCIDENT",
            [None, 70, None],
            70,
            "HIGH",
            "P2"
        )
    ]

    for number, test in enumerate(test_cases, start=1):

        name, scores, expected_score, level, priority = test

        result = assess_incident_risk(scores)

        assert result["risk_score"] == expected_score

        assert result["risk_level"] == level

        assert result["priority"] == priority

        assert result["total_alerts"] == len(scores)

        assert result["unassessed_alerts"] == scores.count(None)

        print(f"\nTEST {number} - {name}")

        print("Linked Alert Scores:", scores)

        print("Incident Risk Score:", result["risk_score"])

        print("Risk Level:", result["risk_level"])

        print("Priority:", result["priority"])

        print("Assessment:", result["assessment_status"])

        print("PASSED")

    # TEST 9 - INVALID SCORE VALIDATION

    for invalid_score in [-1, 101, 50.5, True, "70"]:

        try:

            assess_incident_risk([invalid_score])

        except ValueError:

            continue

        raise AssertionError(
            f"Invalid score accepted: {invalid_score}"
        )

    print("\nTEST 9 - INVALID SCORE VALIDATION")

    print("PASSED")

    # TEST 10 - RISK CATEGORY BOUNDARIES

    boundaries = [
        (0, "LOW", "P4"),
        (24, "LOW", "P4"),
        (25, "MEDIUM", "P3"),
        (49, "MEDIUM", "P3"),
        (50, "HIGH", "P2"),
        (74, "HIGH", "P2"),
        (75, "CRITICAL", "P1"),
        (100, "CRITICAL", "P1")
    ]

    for score, level, priority in boundaries:

        result = assess_incident_risk([score])

        assert result["risk_level"] == level

        assert result["priority"] == priority

    print("\nTEST 10 - RISK CATEGORY BOUNDARIES")

    print("PASSED")

    print("\n" + "=" * 65)

    print("ALL INCIDENT RISK ENGINE TESTS PASSED")

    print("=" * 65)


if __name__ == "__main__":

    run_tests()