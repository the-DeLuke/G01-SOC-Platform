
from correlation_engine import detect_multiple_failed_logins


def event(event_id, minute, event_type, username, ip):
    return {
        "event_id": event_id,
        "timestamp": f"2026-12-28T10:{minute:02d}:00",
        "event_type": event_type,
        "username": username,
        "source_ip": ip
    }


tests = [
    (
        "Different users must not be combined",
        [
            event("A1", 0, "failed_login", "user1", "192.168.1.1"),
            event("A2", 1, "failed_login", "user1", "192.168.1.1"),
            event("A3", 2, "failed_login", "user2", "192.168.1.1")
        ],
        0
    ),
    (
        "Different IPs must not be combined",
        [
            event("B1", 0, "failed_login", "user1", "192.168.1.1"),
            event("B2", 1, "failed_login", "user1", "192.168.1.2"),
            event("B3", 2, "failed_login", "user1", "192.168.1.3")
        ],
        0
    ),
    (
        "Successful login before third failure",
        [
            event("C1", 0, "failed_login", "user1", "192.168.1.1"),
            event("C2", 1, "successful_login", "user1", "192.168.1.1"),
            event("C3", 2, "failed_login", "user1", "192.168.1.1"),
            event("C4", 3, "failed_login", "user1", "192.168.1.1")
        ],
        1
    ),
    (
        "Successful login after third failure",
        [
            event("D1", 0, "failed_login", "user1", "192.168.1.1"),
            event("D2", 1, "failed_login", "user1", "192.168.1.1"),
            event("D3", 2, "failed_login", "user1", "192.168.1.1"),
            event("D4", 3, "successful_login", "user1", "192.168.1.1")
        ],
        1
    )
]

print("CORRELATION EDGE CASE TESTS")
print("----------------------------")

passed = 0

for name, events, expected_count in tests:
    results = detect_multiple_failed_logins(events)

    correct = len(results) == expected_count

    if "Successful login before third failure" in name and results:
        correct = correct and results[0]["successful_login"] is False

    if "Successful login after third failure" in name and results:
        correct = correct and results[0]["successful_login"] is True

    if correct:
        print("PASS:", name)
        passed += 1
    else:
        print("FAIL:", name)
        print("Incidents detected:", len(results))

print("----------------------------")
print("Tests passed:", passed, "/", len(tests))
