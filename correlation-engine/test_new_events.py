
import json
import os

from correlation_engine import load_state, save_state, update_event_history

# Create three new synthetic events
new_events = [
    {
        "event_id": "EVT101",
        "timestamp": "2026-12-28T11:00:00",
        "event_type": "failed_login",
        "username": "user02",
        "source_ip": "192.168.1.20"
    },
    {
        "event_id": "EVT102",
        "timestamp": "2026-12-28T11:01:00",
        "event_type": "failed_login",
        "username": "user02",
        "source_ip": "192.168.1.20"
    },
    {
        "event_id": "EVT103",
        "timestamp": "2026-12-28T11:02:00",
        "event_type": "failed_login",
        "username": "user02",
        "source_ip": "192.168.1.20"
    }
]

# Load existing history
saved_events = load_state()

print("Previous event count:", len(saved_events))

# Process new events
history, duplicates, processed, added = update_event_history(
    new_events, saved_events
)

# Save updated history
save_state(history)

print("\nNEW EVENT TEST RESULTS")
print("------------------------------")
print("New events received:", len(new_events))
print("Duplicates:", duplicates)
print("Previously processed:", processed)
print("New events added:", added)
print("Total events saved:", len(history))
