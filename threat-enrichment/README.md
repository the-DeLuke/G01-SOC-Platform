
# Threat Enrichment Module

## Overview

The Threat Enrichment module is a component of the G01 Security Operations Centre (SOC) Platform. It enriches security incidents with contextual information to help security analysts investigate suspicious activities.

The module receives incident information from the Correlation Engine and adds asset, user, and threat intelligence context using locally maintained JSON datasets.

## Features

- **Asset Enrichment:** Identifies assets using source IP addresses and retrieves hostname, operating system, department, and criticality.
- **User Enrichment:** Retrieves user details, including name, department, role, and account status.
- **Threat Intelligence Enrichment:** Checks source IP addresses against a synthetic threat intelligence dataset.
- **Combined Enrichment:** Combines asset, user, and threat intelligence information into a single enriched incident.
- **Unknown Entity Handling:** Handles unknown IP addresses and usernames without interrupting the enrichment process.

## Project Structure

```text
threat-enrichment/
├── src/
│   ├── __init__.py
│   ├── asset_enrichment.py
│   ├── user_enrichment.py
│   ├── threat_intelligence.py
│   └── enrichment.py
├── data/
│   ├── assets.json
│   ├── users.json
│   └── threat_intelligence.json
├── tests/
│   └── test_enrichment.py
├── requirements.txt
└── README.md
```

## Technology Stack

- Python 3.12
- JSON
- Pytest

## Enrichment Workflow

1. Receives an incident containing fields such as `username` and `source_ip`.
2. Searches the asset dataset using the source IP address.
3. Searches the user dataset using the username.
4. Checks the source IP against the synthetic threat intelligence dataset.
5. Combines the enrichment results into a single incident object.
6. Returns the enriched incident for further SOC processing.

## Input Example

```json
{
    "username": "user01",
    "source_ip": "192.168.1.10",
    "failed_attempts": 3,
    "successful_login": true,
    "severity": "HIGH",
    "severity_score": 75
}
```

## Output Structure

The enriched incident contains the original incident fields along with three additional context objects:

- `asset_context`
- `user_context`
- `threat_context`

Each context object includes a lookup status and, when available, the corresponding dataset information.

## Installation

Navigate to the module directory:

```powershell
cd threat-enrichment
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

## Running Tests

Run the automated tests from the `threat-enrichment` directory:

```powershell
python -m pytest -v
```

The tests validate:

- Known and unknown asset lookups.
- Known and unknown user lookups.
- Known and unknown threat intelligence lookups.
- Combined incident enrichment.

## Integration

The Threat Enrichment module is integrated with the G01 Correlation Engine through the main platform integration script.

Detected incidents are passed to the enrichment function, which adds asset, user, and threat intelligence context.

The enriched incident results are saved in JSON format for further processing by the SOC platform.

## Data and Security Notes

- All datasets contain synthetic lab information.
- Threat intelligence records are intended for demonstration and testing, not live threat detection.
- No real credentials or production security data are required.
- The module is intended for authorized cybersecurity lab environments.

## Future Improvements

- Integration with external threat intelligence feeds.
- Additional asset and user context sources.
- Caching and performance optimization.
- Expanded enrichment validation.
- Integration with incident management and automated response workflows.

---

**Project:** G01-SOC-Platform  
**Module:** Threat Enrichment  
**Language:** Python
