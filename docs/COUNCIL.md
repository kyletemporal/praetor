# LLM Council

Adapted from [karpathy/llm-council](https://github.com/karpathy/llm-council). A durable,
3-stage, multi-model deliberation used for **high-stakes decisions** where one model's
judgement is too risky to act on alone:

- confirming a critical finding before it is reported or escalated,
- adjudicating an intrusive action (advice for the human approver; never a substitute),
- borderline CI/CD gate calls.

## Stages

1. **First opinions.** The question (plus sanitized, fenced context) goes to every model in
   `COUNCIL_MODELS` in parallel: one `council_opinion` Activity per model. Members can be on
   different providers; every call goes through the `LLMProvider` gateway (LiteLLM), so
   Anthropic, OpenAI, Google, Bedrock, Azure, OpenRouter, vLLM and Ollama all work.
2. **Peer review.** Each member gets the **anonymized** responses of the *others* (its own
   response is withheld; model names are replaced by `Response A/B/C…`) and returns a critique and
   a ranking (structured output). This prevents self-preference and brand bias. One
   `council_review` Activity per reviewer, in parallel.
3. **Chairman.** `CHAIRMAN_MODEL` receives the anonymized answers and the aggregate ranking and
   returns one answer, a calibrated **confidence** in [0,1], and a short **dissent** summary
   (`council_chair` Activity).

The verdict also carries the **aggregate ranking** (average position per member), an
**agreement** score (share of eligible reviewers whose #1 matches the aggregate #1), the raw
opinions/reviews, and the total cost.

## Determinism and durability

`CouncilDeliberationWorkflow` (`praetor/workflows/council.py`) holds only orchestration:

- fan-out is `asyncio.gather` over activity handles;
- anonymization labels come from `sha256(deliberation_id | model)`, with no randomness, so
  replay is exact and labels don't leak member order;
- aggregation, agreement and verdict assembly are pure functions in `praetor/domain/council.py`;
- each model call is retried independently (3 attempts); a failed member, reviewer or
  chairman **degrades** the verdict (`degraded=True`, notes explain why) rather than failing it.
  If the chairman fails, the top-ranked member's answer is returned at confidence ≤ 0.5.

Every stage is an Activity in Temporal history, so a deliberation is fully auditable:
who said what, who ranked whom, and what it cost.

## Budget

`COUNCIL_MAX_COST` (USD) is checked between stages. If stage 1 exhausts it, peer review is
skipped; if stage 2 exhausts it, the chairman is skipped (fallback verdict). The cost is also
charged against the engagement's RoE `max_llm_cost_usd`.

## Triggering

`COUNCIL_TRIGGER` selects when the agent loop convenes the council, e.g.
`tier:INTRUSIVE,tier:EXPLOIT,severity:critical,status:needs_confirmation`.
`should_convene(policy, tier=..., finding=...)` is pure and evaluated in the workflow.
`praetor.workflows.council.deliberate(question, context, policy, key=...)` starts the council as a
**child workflow** with id `<parent>/council/<key>`.

In M0, ScanWorkflow convenes it for triaged findings that match the trigger. Council output is
advice: it is attached to the finding's triage record and never by itself changes scope,
approvals, or the gate's decision.

## Configuration

| Setting | Example |
|---|---|
| `COUNCIL_MODELS` | `anthropic/claude-sonnet-5-5,openai/gpt-5,gemini/gemini-2.5-pro` |
| `CHAIRMAN_MODEL` | `anthropic/claude-opus-5-5` |
| `COUNCIL_TRIGGER` | `tier:INTRUSIVE,tier:EXPLOIT,severity:critical,status:needs_confirmation` |
| `COUNCIL_MAX_COST` | `1.0` |
| `COUNCIL_ENABLED` | `true` |

## Code map

- `praetor/domain/council.py`: contracts and pure logic (labels, anonymization, ranking, verdict)
- `praetor/llm/council.py`: prompts, per-stage calls, in-process `Council.deliberate()` (tests and evals)
- `praetor/activities/llm.py`: `council_opinion`, `council_review`, `council_chair`
- `praetor/workflows/council.py`: `CouncilDeliberationWorkflow`, `deliberate()`
- Tests: `tests/unit/test_council.py` (stub provider, 3 members + chairman end to end),
  `tests/replay/test_replay.py` (workflow run + replay)
