
from integration import correlation_engine, enrich_event


def make_event(event_id, timestamp, username, source_ip, event_type):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "username": username,
        "source_ip": source_ip,
        "event_type": event_type
    }


def make_failed_logins(username, source_ip, count, start_minute=0):
    events = []

    for i in range(count):
        minute = start_minute + i
        events.append(
            make_event(
                f"EVT_{username}_{i}",
                f"2026-12-28T10:{minute:02d}:00",
                username,
                source_ip,
                "failed_login"
            )
        )

    return events


# Scenario 1: Three failed logins followed by success
def test_three_failures_then_success():
    events = make_failed_logins("user01", "192.168.1.10", 3)
    events.append(
        make_event("SUCCESS1", "2026-12-28T10:04:00",
                   "user01", "192.168.1.10", "successful_login")
    )

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "HIGH"


# Scenario 2: Three failed logins without success
def test_three_failures_without_success():
    events = make_failed_logins("user01", "192.168.1.10", 3)

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "MEDIUM"


# Scenario 3: Five failed logins followed by success
def test_five_failures_then_success():
    events = make_failed_logins("user01", "192.168.1.10", 5)
    events.append(
        make_event("SUCCESS2", "2026-12-28T10:04:30",
                   "user01", "192.168.1.10", "successful_login")
    )

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "CRITICAL"


# Scenario 4: Five failed logins without success
def test_five_failures_without_success():
    events = make_failed_logins("user01", "192.168.1.10", 5)

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 1
    assert incidents[0]["severity"] == "HIGH"


# Scenario 5: Two users trigger separate incidents
def test_multiple_users_separate_incidents():
    events = make_failed_logins("user01", "192.168.1.10", 3)
    events += make_failed_logins("user02", "192.168.1.20", 3)

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 2
    assert {i["username"] for i in incidents} == {"user01", "user02"}


# Scenario 6: Unknown IP and username are enriched as unknown
def test_unknown_user_and_ip_enrichment():
    incident = {
        "username": "unknown_user",
        "source_ip": "192.168.1.99",
        "failed_attempts": 3,
        "successful_login": False,
        "severity": "MEDIUM",
        "severity_score": 50
    }

    result = enrich_event(incident)

    assert result["asset_context"]["asset_found"] is False
    assert result["user_context"]["user_found"] is False
    assert result["threat_context"]["threat_found"] is False


# Scenario 7: Known asset and user are enriched
def test_known_user_and_asset_enrichment():
    incident = {
        "username": "user01",
        "source_ip": "192.168.1.10",
        "failed_attempts": 3,
        "successful_login": False,
        "severity": "MEDIUM",
        "severity_score": 50
    }

    result = enrich_event(incident)

    assert result["asset_context"]["asset_found"] is True
    assert result["user_context"]["user_found"] is True
    assert result["threat_context"]["threat_found"] is True


# Scenario 8: Events outside the five-minute window
def test_events_outside_five_minute_window():
    events = [
        make_event("E1", "2026-12-28T10:00:00",
                   "user01", "192.168.1.10", "failed_login"),
        make_event("E2", "2026-12-28T10:01:00",
                   "user01", "192.168.1.10", "failed_login"),
        make_event("E3", "2026-12-28T10:07:00",
                   "user01", "192.168.1.10", "failed_login")
    ]

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 0


# Scenario 9: Malformed timestamps
def test_malformed_timestamps():
    events = [
        make_event("E1", "invalid-time",
                   "user01", "192.168.1.10", "failed_login"),
        make_event("E2", "invalid-time",
                   "user01", "192.168.1.10", "failed_login"),
        make_event("E3", "invalid-time",
                   "user01", "192.168.1.10", "failed_login")
    ]

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 0


# Scenario 10: Missing username or source IP
def test_missing_required_fields():
    events = [
        make_event("E1", "2026-12-28T10:00:00",
                   None, "192.168.1.10", "failed_login"),
        make_event("E2", "2026-12-28T10:01:00",
                   "user01", None, "failed_login"),
        make_event("E3", "2026-12-28T10:02:00",
                   None, None, "failed_login")
    ]

    incidents = correlation_engine.detect_multiple_failed_logins(events)

    assert len(incidents) == 0
