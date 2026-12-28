
from integration import correlation_engine, enrich_event


def test_multiple_incidents():

    # Two different users and source IPs
    events = [
        # Incident 1: user01
        {
            "event_id": "TEST001",
            "timestamp": "2026-12-28T10:00:00",
            "username": "user01",
            "source_ip": "192.168.1.10",
            "event_type": "failed_login"
        },
        {
            "event_id": "TEST002",
            "timestamp": "2026-12-28T10:01:00",
            "username": "user01",
            "source_ip": "192.168.1.10",
            "event_type": "failed_login"
        },
        {
            "event_id": "TEST003",
            "timestamp": "2026-12-28T10:02:00",
            "username": "user01",
            "source_ip": "192.168.1.10",
            "event_type": "failed_login"
        },
        {
            "event_id": "TEST004",
            "timestamp": "2026-12-28T10:03:00",
            "username": "user01",
            "source_ip": "192.168.1.10",
            "event_type": "successful_login"
        },

        # Incident 2: user02
        {
            "event_id": "TEST005",
            "timestamp": "2026-12-28T11:00:00",
            "username": "user02",
            "source_ip": "192.168.1.20",
            "event_type": "failed_login"
        },
        {
            "event_id": "TEST006",
            "timestamp": "2026-12-28T11:01:00",
            "username": "user02",
            "source_ip": "192.168.1.20",
            "event_type": "failed_login"
        },
        {
            "event_id": "TEST007",
            "timestamp": "2026-12-28T11:02:00",
            "username": "user02",
            "source_ip": "192.168.1.20",
            "event_type": "failed_login"
        }
    ]

    # Run correlation engine
    incidents = correlation_engine.detect_multiple_failed_logins(events)

    # Enrich every detected incident
    enriched_incidents = [
        enrich_event(incident)
        for incident in incidents
    ]

    # Verify results
    assert len(enriched_incidents) == 2

    assert enriched_incidents[0]["username"] == "user01"
    assert enriched_incidents[0]["asset_context"]["asset_found"] is True

    assert enriched_incidents[1]["username"] == "user02"
    assert enriched_incidents[1]["asset_context"]["asset_found"] is True

    assert enriched_incidents[0]["user_context"]["user_found"] is True
    assert enriched_incidents[1]["user_context"]["user_found"] is True

    print("\nMultiple incident integration test passed!")
    print("Total incidents detected:", len(enriched_incidents))

    for incident in enriched_incidents:
        print(
            incident["username"],
            "|",
            incident["source_ip"],
            "|",
            incident["severity"]
        )


if __name__ == "__main__":
    test_multiple_incidents()
