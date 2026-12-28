
import json
import os
from datetime import datetime, timezone


# -----------------------------------------
# FILE PATHS
# -----------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

DATA_FILE = os.path.join(DATA_DIR, "sample_events.json")
STATE_FILE = os.path.join(DATA_DIR, "engine_state.json")


# -----------------------------------------
# LOAD EVENTS
# -----------------------------------------

def load_events():
    try:
        with open(DATA_FILE, "r") as file:
            return json.load(file)

    except FileNotFoundError:
        print("Sample events file not found.")
        return []

    except json.JSONDecodeError:
        print("Invalid JSON in sample events file.")
        return []


# -----------------------------------------
# LOAD PREVIOUS EVENT HISTORY
# -----------------------------------------

def load_state():
    if not os.path.exists(STATE_FILE):
        return []

    try:
        with open(STATE_FILE, "r") as file:
            state = json.load(file)

        return state.get("events", [])

    except (json.JSONDecodeError, AttributeError):
        print("Invalid state file. Starting with empty history.")
        return []


# -----------------------------------------
# SAVE EVENT HISTORY
# -----------------------------------------

def save_state(events):
    state = {"events": events}

    with open(STATE_FILE, "w") as file:
        json.dump(state, file, indent=4)


# -----------------------------------------
# GET EVENT ID
# -----------------------------------------

def get_event_id(event):
    return event.get("event_id", event.get("id"))


# -----------------------------------------
# REMOVE DUPLICATE EVENTS
# -----------------------------------------

def update_event_history(incoming_events, saved_events):

    history = list(saved_events)

    saved_ids = {
        get_event_id(event)
        for event in saved_events
        if get_event_id(event) is not None
    }

    batch_ids = set()

    batch_duplicates = 0
    previously_processed = 0
    new_events = 0

    for event in incoming_events:

        event_id = get_event_id(event)

        if event_id is None:
            history.append(event)
            new_events += 1
            continue

        if event_id in batch_ids:
            batch_duplicates += 1
            continue

        batch_ids.add(event_id)

        if event_id in saved_ids:
            previously_processed += 1
            continue

        history.append(event)
        saved_ids.add(event_id)
        new_events += 1

    return history, batch_duplicates, previously_processed, new_events


# -----------------------------------------
# CONVERT EVENT TIMESTAMP
# -----------------------------------------

def parse_timestamp(timestamp):

    parsed = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


# -----------------------------------------
# SEVERITY SCORING
# -----------------------------------------

def calculate_severity(failed_attempts, successful_login):

    if failed_attempts >= 5 and successful_login:
        return "CRITICAL", 90

    elif failed_attempts >= 3 and successful_login:
        return "HIGH", 75

    elif failed_attempts >= 5:
        return "HIGH", 70

    elif failed_attempts >= 3:
        return "MEDIUM", 50

    return "LOW", 20


# -----------------------------------------
# CORRELATION ENGINE
# -----------------------------------------

def detect_multiple_failed_logins(events):

    grouped_events = {}

    # Group events by username and source IP.
    for event in events:

        username = event.get("username")
        source_ip = event.get("source_ip")

        if not username or not source_ip:
            continue

        key = (username, source_ip)

        grouped_events.setdefault(key, []).append(event)

    incidents = []

    for (username, source_ip), user_events in grouped_events.items():

        valid_events = []

        for event in user_events:

            timestamp = event.get("timestamp")

            if not timestamp:
                continue

            try:
                parsed_time = parse_timestamp(timestamp)
                valid_events.append((parsed_time, event))

            except (ValueError, TypeError):
                continue

        valid_events.sort(key=lambda item: item[0])

        # Process separate five-minute episodes.
        index = 0

        while index < len(valid_events):

            start_time, start_event = valid_events[index]

            # Only failed logins can start a detection window.
            if start_event.get("event_type") != "failed_login":
                index += 1
                continue

            window_events = []
            end_index = index

            # Collect events within five minutes.
            while end_index < len(valid_events):

                event_time, event = valid_events[end_index]

                difference = (
                    event_time - start_time
                ).total_seconds()

                if difference > 300:
                    break

                window_events.append((event_time, event))
                end_index += 1

            failed_events = [
                (event_time, event)
                for event_time, event in window_events
                if event.get("event_type") == "failed_login"
            ]

            if len(failed_events) < 3:
                index += 1
                continue

            # Check whether a successful login happened
            # after the third failed login.
            third_failed_time = failed_events[2][0]

            successful_events = [
                (event_time, event)
                for event_time, event in window_events
                if (
                    event.get("event_type") == "successful_login"
                    and event_time > third_failed_time
                )
            ]

            successful_login = len(successful_events) > 0
            failed_attempts = len(failed_events)

            severity, score = calculate_severity(
                failed_attempts,
                successful_login
            )

            related_events = [
                event
                for event_time, event in window_events
                if event.get("event_type") in [
                    "failed_login",
                    "successful_login"
                ]
            ]

            incident = {
                "username": username,
                "source_ip": source_ip,
                "failed_attempts": failed_attempts,
                "successful_login": successful_login,
                "related_events": [
                    get_event_id(event)
                    for event in related_events
                ],
                "detection_rule": (
                    "Multiple Failed Logins Followed by Successful Login"
                    if successful_login
                    else "Multiple Failed Login Attempts"
                ),
                "severity": severity,
                "severity_score": score
            }

            incidents.append(incident)

            # Move past this episode to avoid duplicate incidents.
            index = end_index

    return incidents


# -----------------------------------------
# MAIN PROGRAM
# -----------------------------------------

def main():

    print("===================================")
    print("   CORRELATION ENGINE STARTED")
    print("===================================")

    incoming_events = load_events()
    saved_events = load_state()

    print("\nIncoming events received:", len(incoming_events))
    print("Previously saved events:", len(saved_events))

    (
        event_history,
        batch_duplicates,
        previously_processed,
        new_events
    ) = update_event_history(incoming_events, saved_events)

    save_state(event_history)

    print("\nEVENT PROCESSING RESULTS")
    print("-----------------------------------")

    print("Duplicates within batch:", batch_duplicates)
    print("Previously processed events:", previously_processed)
    print("New events added:", new_events)
    print("Total events in history:", len(event_history))

    incidents = detect_multiple_failed_logins(event_history)

    print("\nCORRELATION RESULTS")
    print("-----------------------------------")

    if incidents:

        for incident in incidents:

            print("\nSuspicious activity detected!")
            print("Username:", incident["username"])
            print("Source IP:", incident["source_ip"])
            print("Failed attempts:", incident["failed_attempts"])
            print("Successful login:", incident["successful_login"])
            print("Related events:", incident["related_events"])
            print("Detection rule:", incident["detection_rule"])
            print("Severity:", incident["severity"])
            print("Severity score:", incident["severity_score"])

    else:
        print("No suspicious activity detected.")

    print("\n===================================")
    print("   CORRELATION ENGINE COMPLETED")
    print("===================================")


if __name__ == "__main__":
    main()
