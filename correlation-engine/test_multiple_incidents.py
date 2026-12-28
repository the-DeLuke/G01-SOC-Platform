
from correlation_engine import detect_multiple_failed_logins

events = []

def add_event(event_id, timestamp, event_type):
    events.append({
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "username": "user01",
        "source_ip": "192.168.1.10"
    })


# First suspicious episode
add_event("E1", "2026-12-28T10:00:00", "failed_login")
add_event("E2", "2026-12-28T10:01:00", "failed_login")
add_event("E3", "2026-12-28T10:02:00", "failed_login")

# Second suspicious episode
add_event("E4", "2026-12-28T10:10:00", "failed_login")
add_event("E5", "2026-12-28T10:11:00", "failed_login")
add_event("E6", "2026-12-28T10:12:00", "failed_login")

results = detect_multiple_failed_logins(events)

print("Expected incidents: 2")
print("Detected incidents:", len(results))

for incident in results:
    print(incident["related_events"])
