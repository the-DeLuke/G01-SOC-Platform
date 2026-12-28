

import json
from pathlib import Path

DATA_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "threat_intelligence.json"
)


def load_threat_intelligence():
    """Load threat indicators from the JSON database."""
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def enrich_threat(ip_address):
    """Check whether an IP address matches a known threat indicator."""
    threat_data = load_threat_intelligence()

    threat = threat_data.get(ip_address)

    if threat is None:
        return {
            "ip_address": ip_address,
            "threat_found": False,
            "threat_category": "Unknown",
            "severity": "Unknown",
            "source": "None"
        }

    return {
        "ip_address": ip_address,
        "threat_found": True,
        **threat
    }

