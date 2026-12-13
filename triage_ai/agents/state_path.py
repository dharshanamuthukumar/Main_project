from __future__ import annotations

from typing import Dict, List
from triage_ai.models import AgentEvent, AgentName


class StatePathAgent:
    """Agent 1: State Exploration & Sequence Synthesis for stateful protocols."""

    PROTOCOL_GRAMMARS: Dict[str, List[str]] = {
        "mqtt": ["CONNECT", "CONNACK", "SUBSCRIBE", "PUBLISH", "PUBACK"],
        "http2": ["PREFACE", "SETTINGS", "HEADERS", "DATA", "RST_STREAM"],
        "tls": ["CLIENT_HELLO", "SERVER_HELLO", "CERTIFICATE", "KEY_EXCHANGE", "FINISHED"],
        "ftp": ["USER", "PASS", "PASV", "RETR", "QUIT"],
    }

    def synthesize_sequence(self, protocol: str, stalled: bool) -> tuple[List[str], AgentEvent]:
        proto_key = (protocol or "raw").lower().strip()
        sequence = self.PROTOCOL_GRAMMARS.get(proto_key, ["INIT_HANDSHAKE", "AUTH_OK", "PAYLOAD_INJECT"])
        reason = "AFL++ stalled at shallow state" if stalled else "Initial state-aware seed priming"
        event = AgentEvent(
            agent=AgentName.STATE_PATH,
            action="synthesize_sequence",
            detail=f"{reason}; synthesized {len(sequence)}-step {proto_key.upper()} sequence.",
            payload={"protocol": proto_key, "sequence": sequence},
        )
        return sequence, event
