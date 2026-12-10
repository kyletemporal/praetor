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


def _usage_from(resp: Any, model: str) -> LLMUsage:
    import litellm

    u = getattr(resp, "usage", None)
    prompt = int(getattr(u, "prompt_tokens", 0) or 0)
    completion = int(getattr(u, "completion_tokens", 0) or 0)
    try:
        cost = float(litellm.completion_cost(completion_response=resp) or 0.0)
    except Exception:  # unknown pricing (self-hosted models etc.)
        cost = 0.0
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
    ) -> None:
        self.router = router
        self.embed_model = embed_model
        self.api_base = api_base
        self.timeout_s = timeout_s
        self.max_retries = max_retries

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
        kw: dict[str, Any] = {"timeout": self.timeout_s}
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
        # Small/self-hosted models do better with JSON mode than tool calling.
        mode = (
            instructor.Mode.JSON
            if m.startswith(("ollama/", "ollama_chat/", "hosted_vllm/"))
            else instructor.Mode.TOOLS
        )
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
        resp = await litellm.aembedding(model=m, input=list(texts), **self._kwargs(m))
        vectors = [list(d["embedding"]) for d in resp.data]
        return Embeddings(vectors=vectors, usage=_usage_from(resp, m))
