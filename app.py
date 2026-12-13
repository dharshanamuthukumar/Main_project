from __future__ import annotations

from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from triage_ai.models import CampaignConfig, FuzzTelemetry
from triage_ai.orchestrator import TriageOrchestrator

app = FastAPI(
    title="TRIAGE-AI API",
    description="Trust-Aware Multi-Agent Vulnerability Investigation and Validation",
    version="1.0.0",
)

orchestrator = TriageOrchestrator()
BASE_DIR = Path(__file__).resolve().parent


class CampaignStepRequest(BaseModel):
    config: CampaignConfig
    telemetry: FuzzTelemetry


@app.get("/")
def serve_dashboard() -> FileResponse:
    return FileResponse(BASE_DIR / "index.html")


@app.get("/api/health")
def health_check() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "TRIAGE-AI"})


@app.post("/api/campaign/step")
def run_campaign_step(req: CampaignStepRequest) -> JSONResponse:
    result = orchestrator.run_step(req.config, req.telemetry)
    return JSONResponse(result)


@app.get("/api/events")
def list_events() -> JSONResponse:
    return JSONResponse([e.model_dump() for e in orchestrator.events])


@app.get("/api/dossiers")
def list_dossiers() -> JSONResponse:
    return JSONResponse([d.model_dump() for d in orchestrator.dossiers])
