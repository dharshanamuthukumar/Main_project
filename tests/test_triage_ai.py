from pathlib import Path
from fastapi.testclient import TestClient

from app import app
from triage_ai.agents.evidence_chain import EvidenceChainAgent
from triage_ai.models import CampaignConfig, FuzzTelemetry
from triage_ai.orchestrator import TriageOrchestrator


def test_trust_score_formula():
    agent = EvidenceChainAgent()
    breakdown = agent.compute_trust_score(r_det=1.0, s_asan=1.0, g_trace=1.0, c_mem=1.0)
    assert breakdown.total_score == 1.0

    partial = agent.compute_trust_score(r_det=1.0, s_asan=0.5, g_trace=0.5, c_mem=0.0)
    # 0.40*1.0 + 0.30*0.5 + 0.20*0.5 + 0.10*0.0 = 0.65
    assert partial.total_score == 0.65


def test_orchestrator_end_to_end(tmp_path: Path):
    mem_file = tmp_path / "memory.json"
    orch = TriageOrchestrator(memory_path=str(mem_file))

    config = CampaignConfig(
        target_name="mosquitto",
        protocol="mqtt",
        source_snippet="if (crc32(buf) == 0xDEADBEEF) { parse(); }",
    )
    telemetry = FuzzTelemetry(
        iteration=1,
        coverage_pct=42.5,
        execs_per_sec=1200.0,
        unique_crashes=0,
        unique_hangs=0,
        stalled=True,
        unreached_branches=["crc32_check_branch"],
        sanitizer_logs=["ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020"],
    )

    result = orch.run_step(config, telemetry)
    assert len(result["dossiers"]) == 1
    assert result["dossiers"][0]["cwe_id"] == "CWE-122"
    assert result["dossiers"][0]["trust"]["total_score"] >= 0.85
    assert mem_file.exists()


def test_fastapi_endpoints():
    client = TestClient(app)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    step_resp = client.post(
        "/api/campaign/step",
        json={
            "config": {"target_name": "libpng", "protocol": "raw"},
            "telemetry": {
                "iteration": 1,
                "coverage_pct": 55.0,
                "execs_per_sec": 950.0,
                "unique_crashes": 0,
                "unique_hangs": 0,
                "stalled": False,
                "unreached_branches": ["magic_header_check"],
                "sanitizer_logs": ["WARNING: MemorySanitizer: use-of-uninitialized-value"],
            },
        },
    )
    assert step_resp.status_code == 200
    data = step_resp.json()
    assert len(data["events"]) >= 2
