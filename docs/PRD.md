# PRAETOR: Product Requirements (stub)

> Concise summary. The canonical design documents are linked at the bottom. This file is
> the in-repo pointer, not the source of truth.

## Problem

Security teams run many point tools (ASM, scanners, CI checks, cloud posture) whose output
needs judgement to prioritize and act on. LLM agents can supply that judgement, but agents
that execute free-form commands against live systems are unsafe and unauditable.

## Product

A durable, model-agnostic agent platform for **authorized** offensive-security and DevSecOps
automation. The agent plans; deterministic, scope-checked Temporal Activities act. Every
decision, tool run and model call is recorded in Temporal history.

## Four pillars

1. **Attack Surface Management (ASM):** continuous, scope-bounded discovery of domains, hosts,
   services and exposures, with change detection.
2. **Vulnerability-scan orchestration:** pick, schedule and run allow-listed scanners by risk
   tier, dedupe into tool-agnostic findings, triage with LLMs (and the council for high
   stakes), enrich with EPSS/KEV.
3. **CI/CD gating:** policy decisions on PRs and pipelines (SAST/SCA/secrets/IaC results), with
   explainable pass/fail and council review for borderline calls.
4. **CSPM / IaC posture:** cloud-account and repository posture checks mapped to findings and
   owners.

## Non-negotiables

Authorized targets only (signed RoE: scope, window, max tier, approvers). Deny by default.
Human approval for intrusive actions. BYO model (no vendor lock-in). Full audit trail.
See `CLAUDE.md` for the ten invariants.

## Milestones

M0 walking skeleton → M1 active tooling + isolated intrusive pool → M2 planner loop + approvals
UI → M3 CI/CD gating → M4 CSPM/IaC → M5 continuous ASM + enrichment + integrations.

## Canonical design docs

- Architecture & threat model: _link TBD (canonical design doc)_
- RoE / authorization model: _link TBD_
- LLM Council design: [COUNCIL.md](COUNCIL.md)
- Build prompt / milestone plan: [BUILD_PROMPT.md](BUILD_PROMPT.md)
