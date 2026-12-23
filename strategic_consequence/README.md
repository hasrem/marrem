# Strategic Consequence - AOUN

Independent, safety-first consequence module for AOUN Cyber Shield.

## Principles
- OFF by default. Nothing executes without explicit enable.
- Dry-run by default. Decisions are simulated, not executed.
- Proportionality: warn < restrict < revoke < quarantine.
- SafetyBrake: blocks mass strong actions.
- Human approval: quarantine always requires human approval.
- Zero Trust RBAC: separation of duties. Writer != Approver != Executor.
- Evidence: tamper-evident chain (SHA-256) + AES-256 encrypted storage.

## Roles
- operator: create_event
- analyst: create_event, view_evidence
- approver: approve_quarantine
- executor: execute
- auditor: view_evidence, verify_chain
- admin: create_event, view_evidence, verify_chain

## New in 2026 - Agentic Defense
- TrustEngine: Dynamic Trust Score, not static Role. Good behavior raises trust, risky behavior lowers it and increases adjusted risk.
- AOFDetector: Detects Agentic Offensive Frameworks (ARTEX, Cairn) by Sequential Intent IDs + Robotic Timing + Velocity Burst. Auto-quarantine on detection.
- CryptoAgility: Crypto-Agility Layer + CBOM. Switch from AES-256-GCM to ML-KEM-768 (FIPS 203) via config, no code rewrite.
- Full System Integration: RBAC + Trust + AOF + SafetyBrake + Evidence work together.

## Status
- Production execution: NOT enabled. Dry-run only.
