from __future__ import annotations

from typing import Dict, List
from triage_ai.agents import (
    CampaignMemoryAgent,
    EvidenceChainAgent,
    FuzzReachAgent,
    OracleGapAgent,
    StatePathAgent,
)
from triage_ai.models import (
    AgentEvent,
    CampaignConfig,
    FuzzTelemetry,
    VulnerabilityDossier,
)


class TriageOrchestrator:
    """Coordinates the 5 specialized TRIAGE-AI agents over a fuzzing campaign."""

    def __init__(self, memory_path: str = "campaign_memory.json") -> None:
        self.state_path = StatePathAgent()
        self.fuzz_reach = FuzzReachAgent()
        self.oracle_gap = OracleGapAgent()
        self.evidence_chain = EvidenceChainAgent()
        self.campaign_memory = CampaignMemoryAgent(store_path=memory_path)
        self.events: List[AgentEvent] = []
        self.dossiers: List[VulnerabilityDossier] = []

    def run_step(self, config: CampaignConfig, telemetry: FuzzTelemetry) -> Dict:
        step_events: List[AgentEvent] = []
        step_dossiers: List[VulnerabilityDossier] = []

        # 1. StatePath: synthesize protocol sequences when stalled or at iteration 1
        if telemetry.stalled or telemetry.iteration == 1:
            _, ev = self.state_path.synthesize_sequence(
                protocol=config.protocol or "raw",
                stalled=telemetry.stalled,
            )
            step_events.append(ev)

        # 2. FuzzReach: invert constraints for unreached branches
        if telemetry.unreached_branches:
            _, ev = self.fuzz_reach.solve_constraints(
                unreached_branches=telemetry.unreached_branches,
                source_snippet=config.source_snippet,
            )
            step_events.append(ev)

        # 3. OracleGap: detect non-crashing sanitizer/behavioral anomalies
        if telemetry.sanitizer_logs:
            findings, ev = self.oracle_gap.detect_anomalies(telemetry.sanitizer_logs)
            step_events.append(ev)

            # 4. EvidenceChain + 5. CampaignMemory: validate & persist
            for finding in findings:
                c_mem = self.campaign_memory.query_similarity(
                    target_name=config.target_name,
                    cwe_id=finding["cwe_id"],
                )
                dossier, ev_val = self.evidence_chain.validate_finding(
                    target_name=config.target_name,
                    finding=finding,
                    c_mem=c_mem,
                )
                ev_mem = self.campaign_memory.persist_dossier(dossier)
                step_dossiers.append(dossier)
                step_events.extend([ev_val, ev_mem])

        self.events.extend(step_events)
        self.dossiers.extend(step_dossiers)

        return {
            "iteration": telemetry.iteration,
            "events": [e.model_dump() for e in step_events],
            "dossiers": [d.model_dump() for d in step_dossiers],
        }
