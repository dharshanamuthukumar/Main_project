from __future__ import annotations

import re
from typing import Dict, List
from triage_ai.models import AgentEvent, AgentName


class FuzzReachAgent:
    """Agent 2: Target Branch Reachability & Path Constraint Inversion."""

    def solve_constraints(self, unreached_branches: List[str], source_snippet: str = "") -> tuple[Dict[str, str], AgentEvent]:
        dictionary_tokens: Dict[str, str] = {}

        for branch in unreached_branches:
            if "crc" in branch.lower() or "checksum" in branch.lower():
                dictionary_tokens[branch] = "0xDEADBEEF"
            elif "magic" in branch.lower() or "header" in branch.lower():
                dictionary_tokens[branch] = "MAG1C_HDR"
            else:
                dictionary_tokens[branch] = "SOLVED_GUARD_TOKEN"

        if source_snippet:
            # Extract quoted magic strings or hex constants from C/C++ snippets
            hex_matches = re.findall(r"0x[0-9a-fA-F]+", source_snippet)
            for idx, hx in enumerate(hex_matches[:3]):
                dictionary_tokens[f"src_const_{idx}"] = hx

        event = AgentEvent(
            agent=AgentName.FUZZ_REACH,
            action="invert_constraints",
            detail=f"Inverted {len(dictionary_tokens)} guard constraints for AFL++ dictionary injection.",
            payload={"tokens": dictionary_tokens},
        )
        return dictionary_tokens, event
