"""One-click demonstration script for TRIAGE-AI using examples/vulnerable_target.c."""
from pathlib import Path
from triage_ai.models import CampaignConfig, FuzzTelemetry
from triage_ai.orchestrator import TriageOrchestrator


def main() -> None:
    target_path = Path("examples/vulnerable_target.c")
    source_code = target_path.read_text(encoding="utf-8")

    orchestrator = TriageOrchestrator(memory_path="demo_campaign_memory.json")

    config = CampaignConfig(
        target_name="vulnerable_target",
        protocol="mqtt",
        source_snippet=source_code,
    )

    telemetry = FuzzTelemetry(
        iteration=1,
        coverage_pct=38.4,
        execs_per_sec=1450.0,
        unique_crashes=0,  # Note: 0 crashes! Silent bugs only.
        unique_hangs=0,
        stalled=True,
        unreached_branches=["crc_magic_check"],
        sanitizer_logs=[
            "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010 in parse_mqtt_publish",
            "WARNING: MemorySanitizer: use-of-uninitialized-value in parse_mqtt_publish (qos_flag)",
        ],
    )

    result = orchestrator.run_step(config, telemetry)

    print("\n=== TRIAGE-AI LIVE DEMO ===")
    print(f"Target: {config.target_name} ({config.protocol.upper()})")
    print(f"Unique Crashes Reported by Fuzzer: {telemetry.unique_crashes} (Silent Bugs!)")
    print("\n--- Agent Pipeline Events ---")
    for ev in result["events"]:
        print(f"[{ev['agent']}] {ev['action']}: {ev['detail']}")

    print("\n--- Triaged Vulnerability Dossiers ---")
    for d in result["dossiers"]:
        t = d["trust"]
        print(f"\nID: {d['id']} | {d['cwe_id']} | Severity: {d['severity']} | Silent: {d['is_silent_bug']}")
        print(f"Title: {d['title']}")
        print(
            f"Trust Score: {t['total_score']:.0%} "
            f"(R_det={t['r_det']}, S_asan={t['s_asan']}, G_trace={t['g_trace']}, C_mem={t['c_mem']})"
        )
        print(f"Proposed Patch:\n{d['patch_diff']}")


if __name__ == "__main__":
    main()
