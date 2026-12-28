
import json
from pathlib import Path

# Locate the assets.json file
DATA_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "assets.json"
)


def load_assets():
    """Load asset information from the JSON file."""
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def enrich_asset(ip_address):
    """Find an IP address and return its asset information."""
    assets = load_assets()

    asset = assets.get(ip_address)

    if asset is None:
        return {
            "ip_address": ip_address,
            "asset_found": False,
            "hostname": "Unknown",
            "criticality": "Unknown"
        }

    return {
        "ip_address": ip_address,
        "asset_found": True,
        **asset
    }
