from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List
from triage_ai.models import AgentEvent, AgentName, VulnerabilityDossier


class CampaignMemoryAgent:
    """Agent 5: Longitudinal Memory & RAG Knowledge Base."""

    def __init__(self, store_path: str | Path = "campaign_memory.json") -> None:
        self.store_path = Path(store_path)
        self._records: List[Dict] = self._load()

    def _load(self) -> List[Dict]:
        if self.store_path.exists():
            try:
                return json.loads(self.store_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return []
        return []

    def _save(self) -> None:
        self.store_path.write_text(json.dumps(self._records, indent=2), encoding="utf-8")

    def query_similarity(self, target_name: str, cwe_id: str) -> float:
        if not self._records:
            return 0.45
        matches = sum(
            1 for r in self._records if r.get("cwe_id") == cwe_id or r.get("target_name") == target_name
        )
        return min(1.0, round(0.5 + 0.1 * matches, 2))

    def persist_dossier(self, dossier: VulnerabilityDossier) -> AgentEvent:
        self._records.append({
            "id": dossier.id,
            "target_name": dossier.target_name,
            "cwe_id": dossier.cwe_id,
            "title": dossier.title,
            "trust_score": dossier.trust.total_score,
        })
        self._save()

        event = AgentEvent(
            agent=AgentName.CAMPAIGN_MEMORY,
            action="persist_knowledge",
            detail=f"Indexed {dossier.id} ({dossier.cwe_id}) into CampaignMemory ({len(self._records)} total records).",
            payload={"total_records": len(self._records)},
        )
        return event
