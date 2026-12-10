# Integrations

PRAETOR has two kinds of integration:

1. **Scanners (tools):** PRAETOR *runs* them. Each is a `ToolSpec` in `tools/catalog.py`
   with a risk tier, task queue and strict param schema. Execution goes through `policy_gate`
   and runs in a sandboxed container, and the output is normalized into sanitized `Finding`s.
2. **Connectors:** PRAETOR *reads from or writes to* an existing platform: CSPM findings in,
   tickets/alerts/SIEM events out. Credentials are fetched inside Activities only and never
   enter workflow state (invariant 7).

## Live today

| Integration | Kind | Tier | Target type | Notes |
|---|---|---|---|---|
| ProjectDiscovery **httpx** | scanner | PASSIVE | `http(s)://host` in scope | lab-internal network only |
| Aqua **Trivy** | scanner | PASSIVE | `image:repo:tag` (pinned) | egress only for the vuln DB; cache volume |
| **Checkov** | scanner | PASSIVE | `repo:name` (mounted volume) | `--network none`; offline severity mapping |
| **TruffleHog** | scanner | PASSIVE | `repo:name` (mounted volume) | `--no-verification`, `--network none`; values withheld, SHA-256 fingerprint only |

Verified TruffleHog (testing a found credential against its provider) is an **ACTIVE** action
against a third party. It's planned for M1 as a separate tool that needs human approval.

## Roadmap

Each connector is a read-only (or write-only) Activity behind a `ToolSpec`. Imported findings
go through the same triage, council and persistence path as scanner output.

| Platform | Direction | Milestone | Notes |
|---|---|---|---|
| Wiz | findings/issues in | M4 | GraphQL API; service-account creds |
| Prisma Cloud | findings in, Checkov severities | M4 | also unlocks real Checkov severities |
| Orca | findings in | M4 | |
| AWS Security Hub | findings in (ASFF) | M4 | `account:` targets, assume-role per account |
| Microsoft Defender for Cloud | findings in | M4 | |
| Google SCC | findings in | M4 | |
| Snyk | findings in | M3 | SCA/code; pairs with CI gating |
| Tenable | findings in | M5 | |
| Jira | tickets out | M5 | dedup on `Finding.dedup_key` |
| Slack | approvals + alerts out | M2 | approval buttons call the same Temporal Update |
| Splunk / SIEM | audit + findings out | M5 | AuditEvent JSONL mirror exists today |

None of the commercial connectors are built. The demo uses the three open-source scanners
above against lab targets.

## Adding a scanner

1. `ToolSpec` with `params_schema` (`additionalProperties: false`), a tier and a task queue.
   INTRUSIVE+ tiers can't use `praetor-passive`.
2. A `Tool` class that builds an **argv list** (never a shell string) for `DockerSandbox`, and
   picks a network (`none` if it doesn't need one).
3. A pure `findings_from_report()` that sanitizes all text, plus a fixture-based unit test.
4. Register it in `CATALOG` and add a scope target type if it needs one (`policy/scope.py`).
