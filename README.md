# Tiny SOAR Pipeline

A modular, lightweight SOAR (Security Orchestration, Automation, and Response) pipeline developed in Python. Designed to mimic enterprise SOAR logic (like FortiSOAR or Cortex XSOAR) including Ingestion, Normalization, Enrichment, Triage, and Response.

## 🚀 Features

* **Ingestion:** Parses raw alerts from JSON files (e.g., Sentinel, SumoLogic).
* **Normalization:** Standardizes artifacts into a strictly typed `Incident` model.
* **Enrichment:** Simulates Threat Intelligence lookups using local JSON mocks (Defender TI, Anomali, ReversingLabs).
* **Triage Logic:**
    * Calculates Severity (0-100) based on alert type and IOC verdicts.
    * Applies "Allowlist" suppression logic.
    * Maps alerts to MITRE ATT&CK techniques.
* **Response:**
    * Automated simulation of device isolation for Critical severity.
    * Generates comprehensive Markdown reports using Jinja2 templates.

## 📂 Project Structure

```text
tiny_soar/
├── app/                  # Core application logic
│   ├── models.py         # Dataclasses (Incident, Indicator, Asset)
│   ├── ingest.py         # File ingestion
│   ├── enrich.py         # TI Mock lookup logic
│   ├── triage.py         # Scoring & MITRE mapping
│   └── respond.py        # Output generation & Isolation logic
├── config/               # Business Rules (YAML)
├── data/                 # Input alerts and TI Mocks
├── templates/            # Jinja2 reporting templates
└── main.py               # CLI Entry pa