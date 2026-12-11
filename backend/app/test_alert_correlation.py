from .models import AlertSource

from .alert_correlation import generate_correlation_key


def run_tests():

    print("=" * 65)
    print("NETSHIELD AI - ALERT CORRELATION TEST")
    print("=" * 65)

    base_event = {
        "source": AlertSource.HISTORICAL,
        "attack_type": "SSH-Bruteforce",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "6"
    }

    # TEST 1 - IDENTICAL THREATS

    key1 = generate_correlation_key(**base_event)

    key2 = generate_correlation_key(**base_event)

    assert key1 == key2

    assert len(key1) == 64

    print("\nTEST 1 - IDENTICAL THREATS: PASSED")

    # TEST 2 - DIFFERENT SOURCE IP

    event = {
        **base_event,
        "source_ip": "192.0.2.30"
    }

    assert generate_correlation_key(**event) != key1

    print("TEST 2 - DIFFERENT SOURCE IP: PASSED")

    # TEST 3 - DIFFERENT DESTINATION

    event = {
        **base_event,
        "destination_ip": "192.0.2.40"
    }

    assert generate_correlation_key(**event) != key1

    print("TEST 3 - DIFFERENT DESTINATION: PASSED")

    # TEST 4 - DIFFERENT ATTACK TYPE

    event = {
        **base_event,
        "attack_type": "FTP-BruteForce"
    }

    assert generate_correlation_key(**event) != key1

    print("TEST 4 - DIFFERENT ATTACK TYPE: PASSED")

    # TEST 5 - HISTORICAL AND LIVE SEPARATION

    event = {
        **base_event,
        "source": AlertSource.LIVE
    }

    assert generate_correlation_key(**event) != key1

    print("TEST 5 - HISTORICAL/LIVE SEPARATION: PASSED")

    # TEST 6 - MISSING NETWORK IDENTITY

    event = {
        **base_event,
        "source_ip": None
    }

    assert generate_correlation_key(**event) is None

    print("TEST 6 - MISSING NETWORK IDENTITY: PASSED")

    # TEST 7 - DIFFERENT DESTINATION PORT

    event = {
        **base_event,
        "destination_port": 21
    }

    assert generate_correlation_key(**event) != key1

    print("TEST 7 - DIFFERENT DESTINATION PORT: PASSED")

    print("\n" + "=" * 65)
    print("ALL ALERT CORRELATION TESTS PASSED")
    print("=" * 65)


if __name__ == "__main__":

    run_tests()