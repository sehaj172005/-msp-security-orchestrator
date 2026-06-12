import os
import asyncio
import json
import ipaddress
import logging
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import ollama

app = FastAPI(
    title="MSP Security Orchestrator & SIEM Gateway",
    description="Asynchronous telemetry processing pipeline with local AI enrichment.",
    version="1.0.0"
)

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")

# Input Data Validation Schema
class RMMAlert(BaseModel):
    source: str = Field(..., description="Origin of the alert stream.")
    hostname: str = Field(..., description="The compromised machine name.")
    event_id: int = Field(..., description="Windows Event ID code.")
    raw_log: str = Field(..., description="Unfiltered log data string.")
    extracted_ip: str = Field(..., description="Attacker IP address.")
    username: str = Field(..., description="Target username.")

@app.get("/")
async def health_check():
    """Confirms running operational context."""
    return {"status": "online", "model": OLLAMA_MODEL}

@app.post("/api/v1/alerts/enrich")
async def enrich_alert(alert: RMMAlert):
    """Ingests raw RMM logs, extracts telemetry, and enriches via Ollama threadpools."""
    logging.basicConfig(level=logging.INFO)

    try:
        # Validate extracted IP address early
        try:
            ipaddress.ip_address(alert.extracted_ip)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid extracted_ip format")

        system_prompt = (
            "You are an expert SIEM analyst parsing automated Datto RMM logs. "
            "Analyze the log data and output valid JSON ONLY. Do not write markdown formatting or backticks. "
            "The JSON must contain exactly three keys: 'risk_score' (1-100), "
            "'malicious_intent' (High/Med/Low), and 'recommended_action'."
        )

        user_prompt = f"Analyze this failed login:\nUser: {alert.username}\nIP: {alert.extracted_ip}\nDetails: {alert.raw_log}"

        # Asynchronously offload the execution to prevent blocking the gateway threads
        try:
            response = await asyncio.wait_for(
                asyncio.to_thread(
                    ollama.chat,
                    model=OLLAMA_MODEL,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ],
                    options={"temperature": 0.1}
                ),
                timeout=15.0
            )
        except asyncio.TimeoutError:
            raise HTTPException(status_code=504, detail="AI enrichment timed out")

        # Extract content from common Ollama response shapes
        content = None
        if isinstance(response, dict):
            if "message" in response and isinstance(response["message"], dict):
                content = response["message"].get("content")
            elif "choices" in response and isinstance(response["choices"], list) and len(response["choices"]) > 0:
                first = response["choices"][0]
                if isinstance(first, dict):
                    if "message" in first and isinstance(first["message"], dict):
                        content = first["message"].get("content")
                    else:
                        content = first.get("text") or first.get("content")

        if not content:
            raise HTTPException(status_code=502, detail="Unexpected AI response format")

        # Try to parse structured JSON from the model output and validate keys
        ai_analysis = None
        try:
            parsed = json.loads(content)
            expected_keys = {"risk_score", "malicious_intent", "recommended_action"}
            if not isinstance(parsed, dict) or set(parsed.keys()) != expected_keys:
                raise ValueError("AI returned invalid keys")
            # Validate risk_score
            if not isinstance(parsed["risk_score"], int) or not (1 <= parsed["risk_score"] <= 100):
                raise ValueError("Invalid risk_score value")
            if parsed["malicious_intent"] not in {"High", "Med", "Low"}:
                raise ValueError("Invalid malicious_intent value")
            ai_analysis = parsed
        except Exception:
            # Fall back to preserving raw AI output when parsing fails
            ai_analysis = {"raw": content}

        # Normalize structured data output mirroring a SIEM ingestion payload
        enriched_record = {
            "telemetry_source": alert.source,
            "target_host": alert.hostname,
            "mitre_attack_id": "T1110.001 (Brute Force)",
            "extracted_metadata": {
                "ip": alert.extracted_ip,
                "user": alert.username,
                "windows_event_id": alert.event_id
            },
            "ai_threat_intelligence": ai_analysis
        }

        logging.info("[SIEM INGESTION MATCH]: source=%s host=%s ip=%s user=%s ai=%s",
                     alert.source, alert.hostname, alert.extracted_ip, alert.username, ai_analysis)
        return {"status": "processed", "payload": enriched_record}

    except HTTPException:
        raise
    except Exception as e:
        logging.exception("Pipeline processing failure")
        raise HTTPException(status_code=500, detail=f"Pipeline Processing Failure: {str(e)}")
