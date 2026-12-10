"""Process configuration (env / .env). Read by workers, starters, and the control plane.

Never imported by workflow code: workflows receive the values they need as inputs.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from praetor.domain.council import CouncilPolicy
from praetor.domain.models import FindingStatus, RiskTier, Severity

DEFAULT_MODEL = "ollama/qwen2.5:1.5b"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    # ---- Temporal
    TEMPORAL_ADDRESS: str = "localhost:7233"
    TEMPORAL_NAMESPACE: str = "praetor"
    TEMPORAL_INTRUSIVE_NAMESPACE: str = "praetor-intrusive"
    PASSIVE_TASK_QUEUE: str = "praetor-passive"
    LLM_TASK_QUEUE: str = "praetor-passive"
    INTRUSIVE_TASK_QUEUE: str = "praetor-intrusive"

    # ---- LLM gateway (LiteLLM model strings, e.g. "anthropic/claude-sonnet-5-5",
    #      "openai/gpt-5", "gemini/gemini-2.5-pro", "bedrock/...", "ollama/qwen2.5:1.5b")
    DEFAULT_MODEL: str = DEFAULT_MODEL
    MODEL_ROUTES: dict[str, str] = Field(
        default_factory=dict, description='JSON, task -> model, e.g. {"triage":"openai/gpt-5"}'
    )
    EMBED_MODEL: str = "ollama/nomic-embed-text"
    OLLAMA_API_BASE: str | None = None
    LLM_TIMEOUT_S: float = 240.0
    OPENROUTER_API_KEY: SecretStr | None = None
    ANTHROPIC_API_KEY: SecretStr | None = None
    OPENAI_API_KEY: SecretStr | None = None
    GOOGLE_API_KEY: SecretStr | None = None

    # ---- LLM Council
    COUNCIL_MODELS: Annotated[list[str], NoDecode] = Field(default_factory=lambda: [DEFAULT_MODEL])
    CHAIRMAN_MODEL: str = DEFAULT_MODEL
    COUNCIL_TRIGGER: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "tier:INTRUSIVE",
            "tier:EXPLOIT",
            "severity:critical",
            "status:needs_confirmation",
        ]
    )
    COUNCIL_MAX_COST: float = 1.0
    COUNCIL_ENABLED: bool = True

    # ---- persistence / evidence
    DATABASE_URL: str = "postgresql+asyncpg://praetor:praetor@localhost:5432/praetor"
    S3_ENDPOINT_URL: str | None = "http://localhost:9000"
    S3_ACCESS_KEY_ID: str = "praetor"
    S3_SECRET_ACCESS_KEY: SecretStr = SecretStr("praetor-dev-secret")
    S3_BUCKET: str = "praetor-evidence"
    S3_REGION: str = "us-east-1"

    # ---- tool sandbox
    SANDBOX_MODE: str = Field(default="docker", pattern="^(docker|inprocess)$")
    SANDBOX_NETWORK: str = "praetor-lab-targets"
    SANDBOX_RUNTIME: str | None = None  # e.g. "runsc" (gVisor)
    HTTPX_IMAGE: str = "projectdiscovery/httpx:v1.13.1"
    TRIVY_IMAGE: str = "aquasec/trivy:0.58.1"
    CHECKOV_IMAGE: str = "bridgecrew/checkov:latest"
    TRUFFLEHOG_IMAGE: str = "trufflesecurity/trufflehog:3.88.0"
    SCANNER_EGRESS_NETWORK: str = "praetor-scanner-egress"  # vuln DB / registry only
    SCAN_CACHE_VOLUME: str = "praetor-scan-cache"
    # repo target -> named Docker volume holding its source (read-only in the sandbox)
    REPO_VOLUMES: dict[str, str] = Field(
        default_factory=lambda: {
            "praetor/lab-iac": "praetor-lab-iac",
            "praetor/lab-app": "praetor-lab-app",
        }
    )

    # ---- control plane
    TEMPORAL_UI_URL: str = "http://localhost:8233"

    # ---- audit
    AUDIT_LOG_PATH: str | None = None  # JSONL SIEM mirror; stdout when unset

    @field_validator("COUNCIL_MODELS", "COUNCIL_TRIGGER", mode="before")
    @classmethod
    def _csv(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    def model_for(self, task: str) -> str:
        return self.MODEL_ROUTES.get(task, self.DEFAULT_MODEL)

    def council_policy(self) -> CouncilPolicy:
        tiers: list[RiskTier] = []
        sevs: list[Severity] = []
        stats: list[FindingStatus] = []
        for item in self.COUNCIL_TRIGGER:
            kind, _, val = item.partition(":")
            match kind.strip().lower():
                case "tier":
                    tiers.append(RiskTier[val.strip().upper()])
                case "severity":
                    sevs.append(Severity(val.strip().lower()))
                case "status":
                    stats.append(FindingStatus(val.strip().lower()))
                case _:
                    raise ValueError(f"bad COUNCIL_TRIGGER entry {item!r}")
        return CouncilPolicy(
            members=tuple(dict.fromkeys(self.COUNCIL_MODELS)),  # dedupe, keep order
            chairman=self.CHAIRMAN_MODEL,
            trigger_tiers=tuple(tiers),
            trigger_severities=tuple(sevs),
            trigger_statuses=tuple(stats),
            max_cost_usd=self.COUNCIL_MAX_COST,
            enabled=self.COUNCIL_ENABLED,
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
