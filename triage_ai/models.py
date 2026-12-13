from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AgentName(str, Enum):
    STATE_PATH = "StatePath"
    FUZZ_REACH = "FuzzReach"
    ORACLE_GAP = "OracleGap"
    EVIDENCE_CHAIN = "EvidenceChain"
    CAMPAIGN_MEMORY = "CampaignMemory"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class CampaignConfig(BaseModel):
    target_name: str = Field(..., description="Name of the target binary or library")
    protocol: Optional[str] = Field(default="raw", description="Protocol type (e.g. MQTT, HTTP/2, TLS, raw)")
    source_snippet: str = Field(default="", description="Optional C/C++ source snippet for static/AST analysis")
    max_iterations: int = Field(default=5, ge=1, le=100)


class FuzzTelemetry(BaseModel):
    iteration: int
    coverage_pct: float = Field(ge=0.0, le=100.0)
    execs_per_sec: float = Field(ge=0.0)
    unique_crashes: int = Field(ge=0)
    unique_hangs: int = Field(ge=0)
    stalled: bool = False
    unreached_branches: List[str] = Field(default_factory=list)
    sanitizer_logs: List[str] = Field(default_factory=list)


class AgentEvent(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent: AgentName
    action: str
    detail: str
    payload: Dict[str, Any] = Field(default_factory=dict)


class TrustScoreBreakdown(BaseModel):
    r_det: float = Field(ge=0.0, le=1.0, description="Deterministic Reproducibility")
    s_asan: float = Field(ge=0.0, le=1.0, description="Sanitizer Confirmation (0, 0.5, 1.0)")
    g_trace: float = Field(ge=0.0, le=1.0, description="GDB Stack Trace Integrity")
    c_mem: float = Field(ge=0.0, le=1.0, description="Historical Pattern Alignment")
    total_score: float = Field(ge=0.0, le=1.0, description="Weighted Trust Confidence Score")


class VulnerabilityDossier(BaseModel):
    id: str
    target_name: str
    title: str
    cwe_id: str
    severity: Severity
    is_silent_bug: bool = False
    reproducer_poc: str
    root_cause: str
    patch_diff: str
    trust: TrustScoreBreakdown
    discovered_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
