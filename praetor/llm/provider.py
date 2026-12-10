"""BYO-model LLM gateway.

`LLMProvider` is the only interface the rest of PRAETOR uses to reach a model. The default
adapter, `LiteLLMProvider`, speaks to Anthropic / OpenAI / Google / Bedrock / Azure /
OpenRouter / vLLM / Ollama through LiteLLM, with structured outputs via instructor.
Every call returns `LLMUsage` (tokens + cost) so workflows can enforce budgets.

Only Activities may call a provider (invariant 1).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, runtime_checkable

from pydantic import BaseModel

from praetor.domain.models import LLMUsage

T = TypeVar("T", bound=BaseModel)

Message = dict[str, str]  # {"role": "system"|"user"|"assistant", "content": "..."}


@dataclass(frozen=True, slots=True)
class Completion:
    text: str
    usage: LLMUsage


@dataclass(frozen=True, slots=True)
class Structured[M: BaseModel]:
    value: M
    usage: LLMUsage


@dataclass(frozen=True, slots=True)
class Embeddings:
    vectors: list[list[float]]
    usage: LLMUsage


@runtime_checkable
class LLMProvider(Protocol):
    async def complete(
        self, messages: Sequence[Message], *, model: str | None = None, task: str = "default"
    ) -> Completion: ...

    async def structured(
        self,
        messages: Sequence[Message],
        response_model: type[T],
        *,
        model: str | None = None,
        task: str = "default",
    ) -> Structured[T]: ...

    async def embed(self, texts: Sequence[str], *, model: str | None = None) -> Embeddings: ...


class ModelRouter:
    """task -> model. An explicit `model=` always wins (e.g. council members)."""

    def __init__(self, default: str, routes: dict[str, str] | None = None) -> None:
        self.default = default
        self.routes = dict(routes or {})

    def resolve(self, task: str, model: str | None = None) -> str:
        return model or self.routes.get(task, self.default)


def structured_mode(model: str) -> Any:
    """Pick the instructor mode per provider.

    - Self-hosted models: JSON mode (more reliable than tool calling on small models).
    - Anthropic: MD_JSON (schema in the prompt, JSON parsed from text). Instructor's tool
      modes force `tool_choice`, which current Claude models reject with a 400.
    - Everyone else: tool calling.
    """
    import instructor

    if model.startswith(("ollama/", "ollama_chat/", "hosted_vllm/")):
        return instructor.Mode.JSON
    if model.startswith(("anthropic/", "claude-")) or "/claude-" in model:
        return instructor.Mode.MD_JSON
    return instructor.Mode.TOOLS


def _usage_from(resp: Any, model: str) -> LLMUsage:
    import litellm

    u = getattr(resp, "usage", None)
    prompt = int(getattr(u, "prompt_tokens", 0) or 0)
    completion = int(getattr(u, "completion_tokens", 0) or 0)
    cost = 0.0
    # LiteLLM prices some models only under their bare name ("claude-opus-5-5", not
    # "anthropic/claude-opus-5-5"); try both so budgets are enforced on real spend.
    for name in (model, model.split("/", 1)[-1]):
        try:
            cost = float(litellm.completion_cost(completion_response=resp, model=name) or 0.0)
            break
        except Exception:  # noqa: S112 - unknown pricing (self-hosted models etc.)
            continue
    return LLMUsage(model=model, prompt_tokens=prompt, completion_tokens=completion, cost_usd=cost)


class LiteLLMProvider:
    def __init__(
        self,
        router: ModelRouter,
        *,
        embed_model: str = "ollama/nomic-embed-text",
        api_base: str | None = None,
        timeout_s: float = 120.0,
        max_retries: int = 2,
        max_tokens: int = 16_000,
    ) -> None:
        self.router = router
        self.embed_model = embed_model
        self.api_base = api_base
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.max_tokens = max_tokens

    @classmethod
    def from_settings(cls) -> LiteLLMProvider:
        from praetor.config.settings import get_settings

        s = get_settings()
        return cls(
            ModelRouter(s.DEFAULT_MODEL, s.MODEL_ROUTES),
            embed_model=s.EMBED_MODEL,
            api_base=s.OLLAMA_API_BASE,
            timeout_s=s.LLM_TIMEOUT_S,
        )

    def _kwargs(self, model: str) -> dict[str, Any]:
        # Generous output cap: current Claude models think on every request and thinking
        # counts toward max_tokens (LiteLLM's Anthropic default of 4096 truncates).
        kw: dict[str, Any] = {"timeout": self.timeout_s, "max_tokens": self.max_tokens}
        if model.startswith(("ollama/", "ollama_chat/")) and self.api_base:
            kw["api_base"] = self.api_base
        return kw

    async def complete(
        self, messages: Sequence[Message], *, model: str | None = None, task: str = "default"
    ) -> Completion:
        import litellm

        m = self.router.resolve(task, model)
        resp = await litellm.acompletion(model=m, messages=list(messages), **self._kwargs(m))
        text = resp.choices[0].message.content or ""
        return Completion(text=text, usage=_usage_from(resp, m))

    async def structured(
        self,
        messages: Sequence[Message],
        response_model: type[T],
        *,
        model: str | None = None,
        task: str = "default",
    ) -> Structured[T]:
        import instructor
        import litellm

        m = self.router.resolve(task, model)
        mode = structured_mode(m)
        client = instructor.from_litellm(litellm.acompletion, mode=mode)
        value, raw = await client.chat.completions.create_with_completion(
            model=m,
            messages=list(messages),
            response_model=response_model,
            max_retries=self.max_retries,
            **self._kwargs(m),
        )
        return Structured(value=value, usage=_usage_from(raw, m))

    async def embed(self, texts: Sequence[str], *, model: str | None = None) -> Embeddings:
        import litellm

        m = model or self.embed_model
        kw = {k: v for k, v in self._kwargs(m).items() if k != "max_tokens"}
        resp = await litellm.aembedding(model=m, input=list(texts), **kw)
        vectors = [list(d["embedding"]) for d in resp.data]
        return Embeddings(vectors=vectors, usage=_usage_from(resp, m))
