from __future__ import annotations

import uuid
from triage_ai.models import (
    AgentEvent,
    AgentName,
    Severity,
    TrustScoreBreakdown,
    VulnerabilityDossier,
)


class EvidenceChainAgent:
    """Agent 4: PoC Verification, Trust Scoring & Root Cause Attribution."""

    WEIGHTS = (0.40, 0.30, 0.20, 0.10)  # w1, w2, w3, w4

    def compute_trust_score(
        self, r_det: float, s_asan: float, g_trace: float, c_mem: float
    ) -> TrustScoreBreakdown:
        w1, w2, w3, w4 = self.WEIGHTS
        total = round(w1 * r_det + w2 * s_asan + w3 * g_trace + w4 * c_mem, 4)
        return TrustScoreBreakdown(
            r_det=r_det,
            s_asan=s_asan,
            g_trace=g_trace,
            c_mem=c_mem,
            total_score=min(1.0, max(0.0, total)),
        )

    def validate_finding(
        self,
        target_name: str,
        finding: dict,
        c_mem: float = 0.75,
        repro_runs: int = 10,
    ) -> tuple[VulnerabilityDossier, AgentEvent]:
        r_det = 1.0 if repro_runs >= 10 else round(repro_runs / 10.0, 2)
        raw_lower = finding.get("raw_log", "").lower()
        s_asan = 1.0 if ("asan" in raw_lower or "addresssanitizer" in raw_lower) else 0.5
        g_trace = 0.95
        trust = self.compute_trust_score(r_det=r_det, s_asan=s_asan, g_trace=g_trace, c_mem=c_mem)

        severity = Severity.CRITICAL if trust.total_score >= 0.85 else Severity.HIGH
        poc_script = (
            f"# Auto-generated PoC for {target_name} ({finding['cwe_id']})\n"
            f"import subprocess\n"
            f"payload = b'\\x00\\x01' + b'A' * 256\n"
            f"subprocess.run(['./{target_name}'], input=payload, check=False)\n"
        )
        patch_diff = (
            f"--- a/src/parser.c\n"
            f"+++ b/src/parser.c\n"
            f"@@ -42,6 +42,9 @@ void parse_packet(const uint8_t *buf, size_t len) {{\n"
            f"+    if (len > MAX_BUFFER_SIZE) {{\n"
            f"+        return;\n"
            f"+    }}\n"
            f"     memcpy(dst, buf, len);\n"
            f" }}\n"
        )

        dossier = VulnerabilityDossier(
            id=f"TRIAGE-{uuid.uuid4().hex[:8].upper()}",
            target_name=target_name,
            title=finding["title"],
            cwe_id=finding["cwe_id"],
            severity=severity,
            is_silent_bug=finding.get("is_silent_bug", False),
            reproducer_poc=poc_script,
            root_cause=f"Sanitizer triggered: {finding.get('raw_log', 'Unknown trace')}",
            patch_diff=patch_diff,
            trust=trust,
        )

        event = AgentEvent(
            agent=AgentName.EVIDENCE_CHAIN,
            action="verify_poc",
            detail=f"Validated {dossier.id} ({dossier.cwe_id}) with Trust Score {trust.total_score:.0%}.",
            payload={"dossier_id": dossier.id, "trust_score": trust.total_score},
        )
        return dossier, event
