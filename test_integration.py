
from integration import enrich_event


def test_unknown_ip_and_user():

    incident = {
        "username": "unknown_user",
        "source_ip": "192.168.1.99",
        "failed_attempts": 3,
        "successful_login": True,
        "severity": "HIGH",
        "severity_score": 75
    }

    result = enrich_event(incident)

    assert result["asset_context"]["asset_found"] is False
    assert result["threat_context"]["threat_found"] is False
    assert result["user_context"]["user_found"] is False

    print("Unknown IP and user test passed!")


if __name__ == "__main__":
    test_unknown_ip_and_user()
