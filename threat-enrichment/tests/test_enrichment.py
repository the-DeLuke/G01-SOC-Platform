
from src.enrichment import enrich_event
from src.asset_enrichment import enrich_asset
from src.user_enrichment import enrich_user
from src.threat_intelligence import enrich_threat


# ASSET ENRICHMENT TESTS

def test_known_asset():
    result = enrich_asset("192.168.1.25")

    assert result["asset_found"] is True
    assert result["hostname"] == "WIN-CLIENT-01"
    assert result["criticality"] == "High"


def test_unknown_asset():
    result = enrich_asset("192.168.1.99")

    assert result["asset_found"] is False
    assert result["hostname"] == "Unknown"


# USER ENRICHMENT TESTS

def test_known_user():
    result = enrich_user("asmith")

    assert result["user_found"] is True
    assert result["full_name"] == "Alex Smith"
    assert result["department"] == "IT"
    assert result["account_status"] == "Active"


def test_unknown_user():
    result = enrich_user("unknown_user")

    assert result["user_found"] is False
    assert result["full_name"] == "Unknown"


# THREAT INTELLIGENCE TESTS

def test_known_threat():
    result = enrich_threat("203.0.113.10")

    assert result["threat_found"] is True
    assert result["severity"] == "Critical"
    assert result["threat_category"] == "Command and Control"


def test_unknown_threat():
    result = enrich_threat("203.0.113.99")

    assert result["threat_found"] is False
    assert result["severity"] == "Unknown"


# COMBINED ENRICHMENT TESTS

def test_complete_event_enrichment():
    event = {
        "source_ip": "192.168.1.25",
        "username": "asmith",
        "event_type": "Suspicious Login"
    }

    result = enrich_event(event)

    assert result["asset_context"]["asset_found"] is True
    assert result["user_context"]["user_found"] is True
    assert result["threat_context"]["threat_found"] is False


def test_threat_event_enrichment():
    event = {
        "source_ip": "203.0.113.10",
        "username": "asmith",
        "event_type": "Suspicious Network Connection"
    }

    result = enrich_event(event)

    assert result["threat_context"]["threat_found"] is True
    assert result["threat_context"]["severity"] == "Critical"
    assert result["user_context"]["user_found"] is True
