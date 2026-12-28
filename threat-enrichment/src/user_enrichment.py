
import json
from pathlib import Path

# Locate the users.json file
DATA_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "users.json"
)


def load_users():
    """Load user information from the JSON file."""
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def enrich_user(username):
    """Find a username and return its user information."""
    users = load_users()

    user = users.get(username)

    if user is None:
        return {
            "username": username,
            "user_found": False,
            "full_name": "Unknown",
            "department": "Unknown",
            "role": "Unknown",
            "account_status": "Unknown"
        }

    return {
        "username": username,
        "user_found": True,
        **user
    }
