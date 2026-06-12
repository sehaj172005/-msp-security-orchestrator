# 🛡️ MSP Security Automation & Alert Enrichment Hub

An internal backend operations automation prototype engineered to bridge infrastructure monitoring with AI-driven threat intelligence extraction. This project fulfills core components of modern Managed Service Provider (MSP) DevSecOps workflows.

## 🏗️ System Architecture & Data Flow
1. **Endpoint Automation Layer (`PowerShell`):** A custom scripting script built for Datto RMM monitor policies periodically polls local Windows Security event logs. Upon filtering automated Brute Force anomalies (Event ID 4625), it builds a clean JSON data object.
2. **Ingestion Layer (`Python/FastAPI`):** An asynchronous backend gateway processes incoming endpoint requests concurrently using Python's `asyncio` event loop. Payloads undergo strong data schema typing checks via Pydantic.
3. **AI Triaging Pipeline (`Ollama`):** The system securely routes the raw log context through an offline local `llama3.2` model instance, returning isolated risk vectors without cloud dependency or corporate data exposure leaks.
4. **Log Enrichment Layer:** Standardized alerts are dynamically generated and structurally prepped for direct routing to SIEM tools (e.g., Splunk / Elasticsearch) or visible monitoring workflows within an Open WebUI ecosystem.

## 🛠️ Technical Stack
- **Languages:** Python 3.10+, PowerShell Core
- **Frameworks:** FastAPI, Uvicorn (Asynchronous Web Server Gateway Interface)
- **Data Protocols:** JSON Serialization, Pydantic Document Schema Verification
- **Artificial Intelligence Operations (AIOps):** Ollama LLM orchestration engine (`llama3.2`)

## 🚀 Local Operations Deployment Guide

### 1. Model Engine Inception
Ensure your local Ollama desktop runtime application is active, then fetch the foundational model via your command-line terminal:
```bash
ollama pull llama3.2
```

### 2. Backend API Deployment
Navigate into your core service repository directory, configure dependencies, and activate the local web server layer:
```bash
pip install -r requirements.txt
uvicorn main:app --reload
```
*Verify live running access by exploring the interactive automatic API dashboard playground at: `http://127.0.0`*

### 3. Executing Endpoint Telemetry Triggers
Launch an administrative PowerShell window instance and trigger the monitoring script loop:
```powershell
.\Monitor-SecurityLogs.ps1
```
