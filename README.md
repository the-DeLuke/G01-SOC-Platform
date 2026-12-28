# Security Operations Centre & Automated Incident Response Platform

A modular Security Operations Centre (SOC) platform designed to collect security events, correlate suspicious activities, enrich incidents with contextual threat intelligence, and support incident investigation and response.

This project is being developed as part of the **RedKross Research Foundation Advanced Cybersecurity Engineering Capstone Project (G01)**.

## Project Overview

The platform aims to provide a centralized approach to security monitoring and incident handling by combining log ingestion, event correlation, threat enrichment, incident management, and automated response capabilities.

### Technology Stack

- **Wazuh** – Security monitoring and log management
- **Sysmon** – Windows endpoint telemetry
- **Python** – Event processing, correlation, enrichment, and automation
- **OpenSearch** – Event storage and search

## Project Architecture

| Module | Responsibility |
|---|---|
| Windows Telemetry | Collect Windows security events using Sysmon |
| Linux Telemetry | Collect Linux system and security logs |
| Correlation Engine | Identify suspicious patterns and correlate events |
| Threat Enrichment | Add asset, user, and threat intelligence context |
| Incident Workflow | Support incident creation and management |
| Dashboard/API | Provide incident visibility and API access |
| Validation & Resilience | Test detection, recovery, and reliability |

## Repository Structure

```text
G01-SOC-Platform/
│
├── correlation-engine/
│   ├── correlation_engine.py
│   ├── data/
│   └── README.md
│
├── threat-enrichment/
│   ├── src/
│   │   ├── asset_enrichment.py
│   │   ├── enrichment.py
│   │   ├── threat_intelligence.py
│   │   └── user_enrichment.py
│   ├── data/
│   │   ├── assets.json
│   │   ├── users.json
│   │   └── threat_intelligence.json
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
│
├── integration.py
├── enriched_incidents.json
├── test_integration.py
├── test_enrichment_multiple_incidents.py
├── test_g01_scenario_validation.py
├── .gitignore
└── README.md
