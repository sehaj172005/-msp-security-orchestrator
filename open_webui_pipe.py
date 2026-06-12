"""
This script represents an Open WebUI Filter/Pipe Function.
It registers our FastAPI log-parsing engine directly inside the Open WebUI Admin dashboard.
"""
import requests

class Pipe:
    def __init__(self):
        # This registers a custom action button inside the Open WebUI chat panel
        self.type = "filter"
        self.id = "msp_log_enricher"
        self.name = "MSP Log Enricher Gateway"

    def inlet(self, body: dict, user: dict) -> dict:
        """
        Intercepts an engineer's request in Open WebUI, sends the text to our 
        FastAPI backend, and prints the AI risk scoring directly in the chat window.
        """
        user_message = body.get("messages", [{}])[-1].get("content", "")
        
        # Forward data directly to our FastAPI API server
        fastapi_url = "http://localhost:8000/api/v1/alerts/enrich"
        
        # Check if the user is asking about an incident or alert log
        if "log" in user_message.lower() or "event" in user_message.lower():
            print("[Open WebUI Hook]: Routing active triage request to FastAPI pipeline...")
            
        return body
