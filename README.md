# SENTINEL

**The system that sees itself.**

*Local intelligence. Living reality. Total clarity.*

---

SENTINEL is a modular, offline-sovereign, zero-budget cyber defense operating environment built in Rust + TypeScript. It transforms scattered telemetry into a coherent, time-aware, causally-linked, explainable model of system reality — unified in a single local machine, owned entirely by the defender.

## Architecture

SENTINEL is built on a 12-layer event-driven architecture:

```
┌─────────────────────────────────────────────────────────┐
│  LAYER 12: Response Orchestration                       │
│  LAYER 11: Export and Packaging                         │
│  LAYER 10: UI Layer (React/TypeScript/Tauri)            │
│  LAYER 9:  Plugin Layer (WASM Sandbox)                  │
│  LAYER 8:  Scoring and Explanation                      │
│  LAYER 7:  Rule and Policy Layer                        │
│  LAYER 6:  Graph and Timeline Layer                     │
│  LAYER 5:  Correlation and Enrichment Layer             │
│  LAYER 4:  Normalization Layer                          │
│  LAYER 3:  Storage Layer (SQLite + DuckDB + Parquet)    │
│  LAYER 2:  Ingestion Layer                              │
│  LAYER 1:  Platform Core (Rust)                         │
└─────────────────────────────────────────────────────────┘
```

## First Principles

1. **Local Sovereignty First** — 100% functional without internet
2. **Evidence Over Opinion** — Every claim traces to raw events
3. **Time is a First-Class Dimension** — All state is temporal
4. **Relationships Over Volume** — Graph is the reasoning substrate
5. **Explainability Over Black Boxes** — Every score has a reasoning chain
6. **Human-Controlled Automation** — No unilateral destructive action
7. **Defensive Boundary Absolute** — Zero offensive capabilities
8. **Modular by Construction** — Every crate is independently testable
9. **Zero-Budget Viable** — Runs on commodity hardware, open source only
10. **Pressure-Tested Performance** — Usable during real incidents

## Project Structure

```
sentinel-repo/
├── crates/
│   ├── sentinel-core/             # Event bus, engine, config
│   ├── sentinel-events/           # Canonical event schema (22 entity types)
│   ├── sentinel-ingestion/        # 6 log importers + auto-detection
│   ├── sentinel-normalization/    # Syslog, audit, EVTX, Zeek, procfs
│   ├── sentinel-storage/          # SQLite 16-table schema
│   ├── sentinel-search/           # Tantivy full-text search
│   ├── sentinel-graph/            # Process ancestry, trust graph, DOT/JSON
│   ├── sentinel-timeline/         # Replay engine, causality chains, ATT&CK phases
│   ├── sentinel-correlation/      # Lateral movement, beaconing detection
│   ├── sentinel-scoring/          # Risk scoring, explainability, trends
│   ├── sentinel-rules/            # Sigma rules + 8 advanced detectors
│   ├── sentinel-evidence/         # Immutable vault, SHA-256, audit log
│   ├── sentinel-response/         # Containment, quarantine, rollback
│   ├── sentinel-export/           # HTML/JSON/PDF reports, case bundles
│   ├── sentinel-plugin-sdk/       # Capability-based plugin sandbox
│   ├── sentinel-identity/         # Identity, auth, MFA tracking
│   ├── sentinel-assets/           # Asset inventory, criticality, software
│   ├── sentinel-baseline/         # Adaptive baselines, anomaly, peer groups
│   ├── sentinel-adapters-linux/   # procfs, syslog, inotify, conntrack, auditd
│   ├── sentinel-adapters-windows/ # ETW, registry, WMI, AMSI, prefetch
│   ├── sentinel-forensics/        # MFT, VSS, browser, email, shellbag, USB
│   ├── sentinel-intel/            # YARA, MITRE ATT&CK, JA3, DGA, THQL
│   ├── sentinel-analysis/         # Hypothesis, blast radius, campaign linker
│   ├── sentinel-hardening/        # CIS, NIST 800-53, STIG, drift tracker
│   ├── sentinel-analytics/        # DuckDB, Parquet, time-series queries
│   ├── sentinel-integrations/     # Zeek, Suricata, STIX/TAXII, OTLP, Splunk
│   ├── sentinel-deception/        # Honeypots, canary tokens, attacker profiling
│   ├── sentinel-sandbox/          # Isolated analysis, snapshot/rollback
│   ├── sentinel-ai/               # Isolation forest, NLP, malware classifier
│   ├── sentinel-ebpf/             # Kernel tracing, rootkit detection
│   ├── sentinel-attack-sim/       # Adversary emulation, attack path analysis
│   ├── sentinel-memory/           # Live memory forensics, injection detection
│   ├── sentinel-dpi/              # Deep packet inspection, covert channels
│   ├── sentinel-zero-trust/       # Continuous verification, micro-segmentation
│   ├── sentinel-supply-chain/     # SBOM, typosquatting, build integrity
│   ├── sentinel-autonomous/       # Self-healing, adaptive firewall, kill chain
│   ├── sentinel-recon/            # Subdomain enum, OSINT, fingerprinting
│   ├── sentinel-exploit/          # CVE patterns, exploit chains, payloads
│   ├── sentinel-webapp/           # OWASP Top 10, JWT/OAuth, API testing
│   ├── sentinel-network-attack/   # ARP, VLAN, DNS, wireless assessment
│   ├── sentinel-privesc/          # GTFOBins, kernel exploits, Potato, UAC
│   ├── sentinel-persistence/      # 20+ persistence techniques, evasion
│   ├── sentinel-social/           # Phishing simulator, pretexting
│   ├── sentinel-crypto-attack/    # Hash cracking, cipher analysis, TLS
│   ├── sentinel-cloud-pentest/    # AWS/Azure/GCP/K8s misconfiguration
│   └── sentinel-report-gen/       # CVSS, compliance mapping, narratives
├── apps/
│   └── desktop/                   # Tauri v2 + React 18 desktop app (21 views)
├── rules/                         # Detection & policy rules (YAML)
├── data/                          # Sample data & test fixtures
├── docs/                          # Architecture documentation
├── schemas/                       # JSON schemas
├── scripts/                       # Build & setup scripts
└── tests/                         # Integration & E2E tests
```

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Core engine | Rust + Tokio |
| Event processing | Tokio MPSC channels |
| Graph engine | Petgraph |
| Search index | Tantivy |
| Storage | SQLite (rusqlite) |
| Hashing | SHA-256 (sha2) |
| Analytics | DuckDB (analytical queries) |
| Export | Parquet (cold storage) |
| Serialization | Serde JSON |
| Desktop app | Tauri v2 + React 18 + TypeScript |
| Bundler | Vite |

## Getting Started

### Prerequisites

- Rust 1.87+ (stable)
- Cargo

### Build

```bash
cargo build
```

### Run Tests

```bash
cargo test
```

### Run with sample data

```bash
cargo run -- --data-dir ./sentinel-data
```

## Build Phases

- **Phase 0** ✓ — Foundation (core event bus, schema, storage, graph, normalization)
- **Phase 1** ✓ — Local Intelligence (timeline, process ancestry, network context, cases)
- **Phase 2** ✓ — Evidence & Reporting (vault, custody chain, PDF export)
- **Phase 3** ✓ — Detection & Trust (baselines, anomaly detection, Sigma rules)
- **Phase 4** ✓ — Response & Simulation (containment, rollback, simulation lab)
- **Phase 5** ✓ — Scale & Ecosystem (multi-host, plugins, air-gap deployment)

## Core Data Flow

```
Collection → Normalization → Enrichment → Storage → Graph/Timeline
    → Correlation → Scoring/Explanation → Presentation → Feedback
```

## License

MIT

---

*SENTINEL — Local-First Cyber Defense Operating Environment*
*Total crates: 46 | Tests: 464 | Build phases: 6 (all complete) | Architecture layers: 12*
