from __future__ import annotations

from typing import List
from triage_ai.models import AgentEvent, AgentName


class OracleGapAgent:
    """Agent 3: Non-Crashing Behavioral & Semantic Anomaly Detector."""

    SILENT_PATTERNS = (
        ("heap-buffer-overflow", "CWE-122", "Heap Buffer Overflow (Silent ASan Trap)"),
        ("use-after-free", "CWE-416", "Use-After-Free (Silent ASan Trap)"),
        ("uninitialized", "CWE-457", "Use of Uninitialized Variable (MSan)"),
        ("memory leak", "CWE-401", "Memory Leak / Resource Starvation"),
        ("undefined behavior", "CWE-758", "Undefined Behavior (UBSan)"),
    )

    def detect_anomalies(self, sanitizer_logs: List[str]) -> tuple[List[dict], AgentEvent]:
        findings: List[dict] = []
        for log in sanitizer_logs:
            lower = log.lower()
            for pattern, cwe, title in self.SILENT_PATTERNS:
                if pattern in lower:
                    findings.append({
                        "title": title,
                        "cwe_id": cwe,
                        "raw_log": log,
                        "is_silent_bug": True,
                    })
                    break

        event = AgentEvent(
            agent=AgentName.ORACLE_GAP,
            action="analyze_telemetry",
            detail=f"Detected {len(findings)} non-crashing semantic/sanitizer anomalies.",
            payload={"anomalies_count": len(findings)},
        )
        return findings, event
