# Correlation Engine

## Project
**RedKross Research Foundation – Cybersecurity Internship Programme**  
**Task 4: Advanced Cybersecurity Engineering Capstone Project**  
**Group 01: SOC & Automated Incident Response Platform**

## Assigned Component
Correlation Engine

## Objective
The Correlation Engine analyses incoming security events and identifies suspicious login activity by connecting related events using usernames, source IP addresses and timestamps.

## Features Implemented

1. **Event Processing:** Reads synthetic security events from JSON files.
2. **Duplicate Detection:** Identifies duplicate events using event IDs.
3. **Stateful Event Tracking:** Maintains previously processed event history.
4. **Persistent Storage:** Saves event history in `engine_state.json`.
5. **Restart Recovery:** Restores previously saved events when the engine runs again.
6. **Event Correlation:** Groups events by username and source IP.
7. **Time-Based Detection:** Analyses events within a five-minute window.
8. **Severity Scoring:** Assigns MEDIUM, HIGH or CRITICAL severity based on failed login attempts and successful login activity.
9. **Multiple Incident Detection:** Detects separate suspicious login episodes.

## Detection Rules

| Condition | Severity | Score |
|---|---|---:|
| 3–4 failed logins without success | MEDIUM | 50 |
| 5+ failed logins without success | HIGH | 70 |
| 3–4 failed logins followed by success | HIGH | 75 |
| 5+ failed logins followed by success | CRITICAL | 90 |

## Technologies Used

- Python 3.9.5
- JSON
- VS Code

## Folder Structure

```text
correlation-engine/
│
├── data/
│   ├── sample_events.json
│   └── engine_state.json
│
├── tests/
│
├── correlation_engine.py
├── test_new_events.py
├── test_correlation.py
├── test_multiple_incidents.py
└── README.md
```

## How to Run

1. Open the project folder in VS Code.
2. Open the terminal.
3. Run the following command:

```bash
python correlation_engine.py
```

## Testing Performed

The following tests were performed using synthetic security events:

- Duplicate event detection.
- Previously processed event identification.
- Persistent event history.
- Restart recovery.
- Severity scoring for four scenarios.
- Detection of three failed login attempts.
- Detection of successful login after failed attempts.
- Rejection of fewer than three failed attempts.
- Five-minute correlation window testing.
- Separation of events belonging to different users.
- Separation of events belonging to different IP addresses.
- Detection of multiple suspicious login episodes.

**Test results:** All executed test cases passed.

## Sample Detection Output

The engine successfully detected:

**Incident 1**
- Username: user01
- Source IP: 192.168.1.10
- Failed attempts: 3
- Successful login: Yes
- Severity: HIGH
- Score: 75

**Incident 2**
- Username: user02
- Source IP: 192.168.1.20
- Failed attempts: 3
- Successful login: No
- Severity: MEDIUM
- Score: 50

## Scope and Limitations

This component is developed using synthetic security event data.

It is responsible only for event correlation, duplicate detection, event history management, detection rules and severity scoring.

Windows/Linux telemetry collection, threat enrichment, incident workflow, dashboard/API development and validation/resilience are handled by other group members.

The current implementation demonstrates the assigned correlation functionality; it does not claim to implement all project-wide acceptance criteria.

## Conclusion

The Correlation Engine successfully processes synthetic security events, maintains event history, identifies suspicious login patterns and assigns severity scores. It is ready for integration testing with the other Group 01 components.
