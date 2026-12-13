# TRIAGE-AI: Trust-Aware Multi-Agent Vulnerability Investigation and Validation
## Comprehensive System Specification, Scope, Tech Stack & Development Roadmap

---

## 1. Executive Summary & Project Overview

**TRIAGE-AI** is an advanced AI-augmented software security platform designed to overcome the critical limitations of modern greybox fuzzing tools (such as AFL++) and LLM-based static analysis. While traditional fuzzers rely on coverage feedback and crash detection, they struggle with deep program states, non-crashing logic bugs, complex reachability constraints, and high manual triage overhead.

TRIAGE-AI introduces a **cooperative multi-agent intelligence layer** consisting of five specialized AI agents that interface directly with AFL++, dynamic binary instrumentation tools (GDB, ASan, LLVM), and a persistent campaign memory vector store.

```
+---------------------------------------------------------------------------------------------------+
|                                       TRIAGE-AI ARCHITECTURE                                      |
+---------------------------------------------------------------------------------------------------+
|                                                                                                   |
|   +-------------------------------------------------------------------------------------------+   |
|   | 1. Target Ingestion & Instrumentation (AFL++ Clang, AddressSanitizer, UBsan, GDB)        |   |
|   +---------------------------------------------+---------------------------------------------+   |
|                                                 |                                                 |
|                                                 v                                                 |
|   +-------------------------------------------------------------------------------------------+   |
|   | 2. Greybox Fuzzing Engine & Dynamic Telemetry Collector (Coverage Bitmaps, Traces, Logs)  |   |
|   +---------------------------------------------+---------------------------------------------+   |
|                                                 |                                                 |
|                                                 v                                                 |
|   +-------------------------------------------------------------------------------------------+   |
|   | 3. TRIAGE-AI MULTI-AGENT ORCHESTRATION PIPELINE                                           |   |
|   |                                                                                           |   |
|   |   +---------------------+   +---------------------+   +---------------------+             |   |
|   |   |   StatePath Agent   |   |   FuzzReach Agent   |   |   OracleGap Agent   |             |   |
|   |   | (Sequence & States) |   | (Constraint Solving)|   | (Silent Bug Hunter) |             |   |
|   |   +----------+----------+   +----------+----------+   +----------+----------+             |   |
|   |              |                         |                         |                        |   |
|   |              +-------------------------+-------------------------+                        |   |
|   |                                        |                                                  |   |
|   |                                        v                                                  |   |
|   |                     +--------------------------------------+                              |   |
|   |                     |         EvidenceChain Agent          |                              |   |
|   |                     | (PoC Validation & Trust Score Metric)|                              |   |
|   |                     +------------------+-------------------+                              |   |
|   |                                        |                                                  |   |
|   |                                        v                                                  |   |
|   |                     +--------------------------------------+                              |   |
|   |                     |        CampaignMemory Agent          |                              |   |
|   |                     |  (RAG Knowledge Base & Seed Bank)    |                              |   |
|   |                     +--------------------------------------+                              |   |
|   +-------------------------------------------------------------------------------------------+   |
|                                                 |                                                 |
|                                                 v                                                 |
|   +-------------------------------------------------------------------------------------------+   |
|   | 4. Triaged Vulnerability Dossier (Reproducer PoC, ASan Root Cause, Patch Diff, CVE Score) |   |
|   +-------------------------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Project Scope & Research Gaps Addressed

### 2.1 Limitations of Existing Technologies
1. **Unreachable Code & Magic Checks**: Greybox fuzzers get stuck on checksums, magic numbers, cryptographic hashes, and complex nested branching conditions.
2. **State-Machine Blindness**: Protocols (MQTT, TLS, HTTP/2, FTP) require precise multi-step handshakes; random byte mutation fails to maintain state protocol validity.
3. **The "Oracle Gap" (Silent Failures)**: Traditional fuzzers only detect fatal signals (`SIGSEGV`, `SIGABRT`, `SIGBUS`). Memory corruption, data leaks, uninitialized variable reads, and resource starvation often execute without an immediate crash.
4. **High False Positive & LLM Hallucinations**: Standalone LLMs hallucinate vulnerabilities that cannot be reproduced dynamically.
5. **Campaign Isolation**: Fuzzing runs start from scratch; learned invariants, token dictionaries, and successful mutation grammars from previous campaigns are lost.

### 2.2 Functional Scope of TRIAGE-AI
- **Dynamic Seed Synthesis**: Generate contextually valid seed corpuses and mutation dictionaries using LLM-driven constraint extraction.
- **State-Aware Protocol Fuzzing**: Construct deterministic input sequences for stateful targets.
- **Differential & Semantic Oracle Detection**: Analyze memory footprint, execution traces, and sanitizer outputs to catch non-crashing bugs.
- **Trust-Aware Evidence Validation**: Execute prospective PoCs in isolated micro-containers to formally verify exploitability and generate deterministic reproduction artifacts.
- **Cross-Campaign Knowledge Retention**: Store vulnerability embeddings, target AST features, and past bug signatures in a vector database.

---

## 3. The 5 Specialized AI Agents: Detailed Architecture

### Agent 1: StatePath Agent
- **Role**: State Exploration & Sequence Synthesis.
- **Mechanism**: Parses protocol specifications, state machine definitions, and AST call graphs. When AFL++ stalls at a shallow state, StatePath synthesizes valid pre-requisite packet sequences (e.g., `CONNECT` -> `CONNACK` -> `SUBSCRIBE`) to advance the target into deeper states before injecting fuzz payloads.
- **Tools**: Tree-Sitter (C/C++ AST parser), Protocol Grammar Generators, AFL++ custom mutator scripts.

### Agent 2: FuzzReach Agent
- **Role**: Target Branch Reachability & Path Constraint Inversion.
- **Mechanism**: Inspects AFL++ branch coverage bitmaps (`afl-showmap`, `llvm-cov`). Identifies dominant unreached basic blocks, extracts condition checks from decompiled/source code (e.g., `if (crc32(buf) == expected)`), and prompts the LLM or symbolic solvers to compute exact byte sequences that bypass the guard conditions.
- **Tools**: LLVM Pass instrumentation, Z3 SMT Solver bridge, AFL++ Dictionary injector (`-x dict`).

### Agent 3: OracleGap Agent
- **Role**: Non-Crashing Behavioral & Semantic Anomaly Detector.
- **Mechanism**: Monitors secondary execution signals beyond standard exit codes. Evaluates AddressSanitizer (ASan), UndefinedBehaviorSanitizer (UBSan), MemorySanitizer (MSan) warnings, memory leak deltas, unexpected standard error logs, and execution time anomalies.
- **Tools**: ASan log parser, Valgrind / GDB telemetry hooks, eBPF system call profiler.

### Agent 4: EvidenceChain Agent
- **Role**: PoC Verification, Trust Scoring & Root Cause Attribution.
- **Mechanism**: Takes potential bug candidates, synthesizes standalone C/Python reproducer scripts, executes them in a sandboxed runtime, captures GDB backtraces, and computes a **Trust Confidence Score (0% - 100%)** based on deterministic reproducibility, sanitizer confirmation, and stack trace stability.
- **Tools**: GDB/Python API, Docker sandbox runner, CVE/CWE Taxonomy classifier.

### Agent 5: CampaignMemory Agent
- **Role**: Longitudinal Memory & RAG Knowledge Base.
- **Mechanism**: Persists successful crash seeds, code pattern embeddings, sanitizer signatures, and generated patches into a vector store (ChromaDB / Qdrant). When testing new revisions or similar libraries, it retrieves historical bug patterns to prime AFL++ seed queues.
- **Tools**: ChromaDB / FAISS, Sentence-Transformers (`all-MiniLM-L6-v2` or `codebert-base`), LangChain / LlamaIndex.

---

## 4. Recommended Technology Stack

### A. Fuzzing & Binary Analysis Engine (Core Backend)
| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Fuzzing Engine** | **AFL++ (v4.21c+)** | Fast LLVM-mode greybox coverage-guided fuzzing |
| **Sanitizers** | **ASan, UBSan, MSan (Clang 17+)** | Memory safety violation and semantic bug trapping |
| **Debugger & Tracing** | **GDB (Python API) + `perf` / eBPF** | Backtrace extraction, register inspection, execution profiling |
| **Symbolic Analysis** | **Z3 SMT Solver / Angr (Optional)** | Guard condition solving for hard constraints |

### B. AI & Multi-Agent Orchestration Layer
| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Agent Framework** | **LangGraph / CrewAI / AutoGen** | Stateful cyclic agent workflows, tool-calling, and arbitration |
| **LLM Inference** | **Claude 3.5 Sonnet / GPT-4o / DeepSeek-Coder-V2** | High-precision code analysis, constraint solving, patch generation |
| **Local LLM Option** | **Ollama (Qwen 2.5 Coder 32B / DeepSeek-R1 14B)** | Air-gapped, privacy-compliant enterprise vulnerability analysis |
| **Vector Database** | **ChromaDB / Qdrant** | Embedding storage for campaign memory, AST signatures, crash seeds |
| **Code Embeddings** | **Voyage-Code-2 / OpenAI `text-embedding-3-small` / CodeBERT** | Semantic search across historical repositories & bug reports |

### C. Backend API & Execution Engine
| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **API Server** | **FastAPI (Python 3.11+)** | High-throughput asynchronous REST & WebSocket API |
| **Task Queue** | **Celery + Redis** | Asynchronous management of long-running AFL++ fuzz campaigns |
| **Sandboxing** | **Docker / gVisor / nsjail** | Safe, isolated execution of untrusted PoC exploit scripts |

### D. User Interface & Visualization (Frontend)
| Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Web Dashboard** | **Modern Vanilla JS / React + Tailwind / Chart.js** | Real-time AFL++ telemetry, agent trace logs, interactive code viewer |
| **Terminal Stream** | **Xterm.js + WebSockets** | Live interactive console for AFL++ status screens and GDB sessions |
| **Report Engine** | **Markdown + PDF Export (Puppeteer / jsPDF)** | Publication-grade vulnerability triage and remediation reports |

---

## 5. Step-by-Step Implementation Roadmap

```mermaid
gantt
    title TRIAGE-AI Development Timeline (Aug 2026 - May 2027)
    dateFormat  YYYY-MM-DD
    section Phase 1: Inception
    Literature Survey & Problem Formulation       :2026-08-01, 2026-09-30
    section Phase 2: Environment
    AFL++ Testbed & Clang ASan Sandbox Setup     :2026-10-01, 2026-11-30
    section Phase 3: Reachability
    StatePath & FuzzReach Agent Development       :2026-12-01, 2027-01-31
    section Phase 4: Validation
    OracleGap & EvidenceChain Agent Implementation:2027-02-01, 2027-03-31
    section Phase 5: Integration
    CampaignMemory, UI Dashboard, Paper & Review  :2027-04-01, 2027-05-31
```

### Phase-by-Phase Breakdown:

#### **Phase 1: Literature Survey & Baseline Setup (Q1: Aug - Sep 2026)**
- Review benchmark suites (LAVA-M, Magma, Google FuzzBench, Juliet Suite).
- Establish baseline AFL++ fuzzing metrics on standard C/C++ targets (e.g., LibTIFF, libpng, OpenSSL, Mosquitto MQTT).
- Define schema for Agent I/O messages and Trust Score mathematical model.

#### **Phase 2: Environment & Instrumentation Pipeline (Q2: Oct - Nov 2026)**
- Create automated Docker build pipeline for instrumenting C/C++ repositories with Clang `afl-clang-fast` + ASan/UBSan.
- Implement AFL++ output watcher to extract live telemetry (bitmap density, execution speed, unique hangs/crashes, unreached branch lists).
- Build Celery worker queue to spin up and terminate fuzzing jobs on demand.

#### **Phase 3: StatePath & FuzzReach Agents (Q3: Dec 2026 - Jan 2027)**
- **StatePath**: Implement AST parser to map function dependency trees and generate sequence-aware protocol seeds.
- **FuzzReach**: Build feedback loop that extracts unreached branches from `llvm-cov`, prompts LLM to generate targeted inputs satisfying guards, and injects them into AFL++ queue (`afl/queue`).

#### **Phase 4: OracleGap & EvidenceChain Agents (Q3-Q4: Feb - Mar 2027)**
- **OracleGap**: Implement dynamic monitors for non-crashing bugs (memory leaks, assertion failures, out-of-bounds reads caught by ASan without SIGSEGV).
- **EvidenceChain**: Build automated GDB script generator that executes crashing inputs, extracts call stacks, verifies reproducibility 10/10 times, and computes the Trust Score.

#### **Phase 5: CampaignMemory, Integration, UI & Publication (Q4: Apr - May 2027)**
- **CampaignMemory**: Connect ChromaDB vector database with code embeddings to index every validated bug, root cause, and patch.
- **Web UI**: Deploy interactive dashboard for real-time campaign monitoring, agent reasoning logs, and one-click PDF triage reports.
- **Publication**: Draft research paper comparing TRIAGE-AI against baseline AFL++ and vanilla LLMs on FuzzBench/Magma.

---

## 6. Mathematical Model for Trust Score Calculation

The **Trust Confidence Score ($S_{trust}$)** is computed as a weighted harmonic index:

$$S_{trust} = w_1 \cdot R_{det} + w_2 \cdot S_{asan} + w_3 \cdot G_{trace} + w_4 \cdot C_{mem}$$

Where:
- $R_{det} \in [0, 1]$: **Deterministic Reproducibility** (percentage of 10 consecutive executions that trigger identical control-flow path).
- $S_{asan} \in \{0, 0.5, 1\}$: **Sanitizer Confirmation** (1.0 for hard ASan crash, 0.5 for non-fatal UB/leak warning, 0.0 for pure heuristic).
- $G_{trace} \in [0, 1]$: **GDB Stack Trace Integrity** (valid function frame resolution with exact line numbers).
- $C_{mem} \in [0, 1]$: **Historical Pattern Alignment** (similarity cosine metric from CampaignMemory).
- Recommended weights: $w_1 = 0.40, w_2 = 0.30, w_3 = 0.20, w_4 = 0.10$.

---

## 7. Expected Project Deliverables
1. **Fully Functional Multi-Agent System**: Integrated with AFL++ via Python FastAPI backend.
2. **Interactive Operator Dashboard**: Featuring real-time fuzz stats, live multi-agent communication traces, and vulnerability triage views.
3. **Automated Exploit & Patch Engine**: Auto-generated standalone reproduction scripts (`poc.py` / `poc.c`) and proposed C/C++ git diff patches.
4. **Conference/Journal Research Publication**: Benchmarking results demonstrating higher branch coverage, lower time-to-exploit, and zero hallucinated triage findings.
