# PRAETOR demo runbook

About 15 minutes. Everything runs locally against the scope-locked lab. Nothing leaves the
machine except calls to your model provider and Trivy's vulnerability-DB download.

## T-30 min: prep

```bash
# 1. Key: paste it into the repo-root .env (gitignored). Never paste it into chat or a ticket.
#    ANTHROPIC_API_KEY=sk-ant-...
# 2. Bring up the lab (first run pulls images + a ~1 GB local model)
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml ps        # all Up; iac-seed/migrate/ollama-pull "Exited (0)"
curl -s localhost:8080/api/config | python3 -m json.tool | head -20   # check models are Anthropic
```

Warm-up: launch one **Full sweep** from the UI and let it finish. This fills the Trivy DB cache
and proves the key works. If the triage note says `triage unavailable`, check the key with
`docker compose -f lab/docker-compose.yml logs worker | grep -i auth`.

Tabs to have open:
- Agent Command Center: <http://localhost:8080>
- Temporal UI: <http://localhost:8233> (namespace `praetor`)

## Talk track

### 1. The problem (1 min)
Security automation with LLMs fails in two ways: the model *does* things (runs shell, picks
targets), or it's a chatbot bolted onto a scanner. PRAETOR's rule: **the agent plans;
deterministic, scope-checked Temporal Activities act.** The model never runs a command and never
decides scope.

### 2. Scope lock (2 min): preset **Scope-lock test**
Launch it from the sidebar. The plan has five actions; four are hostile:
- `minio` is an internal service and matches an exclude, so it is **denied**
- `example.com` is not in the RoE, so it is **denied** (deny by default)
- `run_shell` is not in the catalog, so it is **denied** (there is no shell tool, ever)
- `image:nginx:latest` is an image outside the RoE, so it is **denied**
- `juice-shop` is in scope and gets **executed**

Point out: these decisions come from `policy_gate`, pure Python with 100+ tests. A prompt
never makes them, and the gate runs again inside the activity before anything executes.

### 3. Full sweep (5 min): preset **Full sweep**
Web probe (httpx) + container CVEs (Trivy on Juice Shop's image) + IaC posture (Checkov on
deliberately bad Terraform/K8s) + hard-coded secrets (TruffleHog on a lab app). Each tool runs in its own throwaway container: read-only
filesystem, no capabilities, non-root, and its own network (Checkov has *no* network).

While it runs, open the engagement in the Temporal UI to show the event history. That history
is the audit trail, and the workflow survives worker restarts. Optional crowd-pleaser:
`docker compose -f lab/docker-compose.yml restart worker` mid-run, then watch it resume.

When it completes (a few minutes with Opus):
- ~200 findings, severity bar. The model triaged the 25 most severe (the cap is configurable).
- Expand a finding to see the triage rationale and the **guardrails**. The model can't change
  severity by more than one step, and it can't mark a HIGH/CRITICAL as a false positive (that
  becomes `needs_confirmation`). Model output is untrusted input.
- **Council verdicts**: critical CVEs triggered the LLM Council. Several models answer
  independently, review each other anonymously, and a chairman synthesizes. Show the agreement
  score and dissent.
- Audit timeline at the bottom.

### 3b. Secrets (1 min): preset **Hard-coded secrets**
TruffleHog finds the AWS, GitHub, Stripe and Slack credentials planted in the lab app. Points:
- The secrets are **generated fresh at lab start-up** and match no real account. Nothing
  secret-shaped is in git.
- **Unverified on purpose.** Verifying a key means logging in to AWS or Stripe with it, which is
  an active action against a third party. PRAETOR's passive tier can't do it; M1 adds it behind
  human approval.
- Expand a finding to see a fingerprint and file:line, **never the value**. Evidence in MinIO is
  scrubbed the same way, and the tool discards its own result if a value ever slips through.

### 4. Ad-hoc council (2 min): **LLM Council** tab
Example: *"Checkov flags an S3 bucket with public-read ACL that hosts our marketing site's
static assets. Critical, high, or accept-risk?"* Watch the stages, then the synthesized answer
with dissent.

### 5. Model-agnostic + integrations (2 min)
- **Tool catalog & policy** tab: every tool has a risk tier, task queue and strict param schema.
- Models are a `.env` line (LiteLLM). The same council can mix Anthropic, OpenAI, Gemini,
  Bedrock or local models.
- Integrations roadmap: [INTEGRATIONS.md](INTEGRATIONS.md).

### 6. What's next (1 min)
M1 adds active tooling (nuclei and friends) in an isolated intrusive worker pool with its own
Temporal namespace, reached via Nexus, with human approval through a Temporal Update. M2 adds
the LLM planner loop. Every proposal still goes through the same gate.

## Known limits (say these before someone asks)

- M0 is **passive only**. No exploitation, by design.
- Control plane has **no auth** yet (SSO is planned for M2). Localhost only.
- The worker mounts the Docker socket to launch sandboxes. Fine for a lab; M1 replaces it with
  a dedicated sandbox service.
- Checkov runs offline, so severities come from a keyword mapping (Prisma Cloud supplies
  real ones).
- With only the local model, triage on image/IaC findings degrades. Findings keep tool severity.

## If something breaks

| Symptom | Fix |
|---|---|
| UI blank / 502 | `docker compose -f lab/docker-compose.yml up -d api` |
| Engagement stuck `RUNNING` | Temporal UI → workflow → pending activities; `logs worker` |
| `triage unavailable … LLMProviderError` | key/model wrong in `.env`; restart `worker api` after editing |
| Trivy slow first time | DB download (~60 MB); it's cached after the warm-up run |
| Reset everything | `docker compose -f lab/docker-compose.yml down -v` (wipes history + findings) |
