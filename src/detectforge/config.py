"""Centralized configuration, read from environment variables and an optional .env file."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="DETECTFORGE_", extra="ignore")

    data_dir: Path = Path("data")
    # UI: build the SigmaHQ index on first launch if missing (needed on a fresh cloud deploy).
    ui_auto_fetch_index: bool = True
    # UI: allow the "Ask the agent" button. Off by default so a public deployment can't spend the
    # model quota; turn it on locally with DETECTFORGE_UI_ALLOW_AGENT_RUNS=true in .env.
    ui_allow_agent_runs: bool = False
    # UI: an optional note shown above the agent buttons when runs are on (e.g. why a public
    # deployment allows them). DETECTFORGE_UI_AGENT_NOTE in the deployment's secrets; empty = none.
    ui_agent_note: str = ""
    # UI: on a hosted copy with no runs of its own, copy the committed snapshot of the evaluation's runs
    # into data/runs first, so runs and decisions made there are added to it (see ui/workspace.py).
    ui_start_from_snapshot: bool = False
    # Review: who may approve or reject, as "name:key,name:key" (each key 16+ characters). The UI
    # asks for the key and records the matching name, so typing someone's name isn't enough.
    # Unset = approving is off.
    reviewer_keys: SecretStr | None = None
    # UI: the key that unlocks editing on the Settings page (approvers, agent runs, model, budgets,
    # quality checks). Unset = the page is read-only, as on a public deployment.
    ui_admin_key: SecretStr | None = None
    # Export: open approved rules as a pull request in a team's detection-rules repo on GitHub.
    # Unset repo or token = only the download. Use a fine-grained token for that one repo, with
    # Contents and Pull requests read/write; the PR is merged by a person in that repo.
    export_github_repo: str = ""
    export_github_token: SecretStr | None = None
    export_github_base: str = "main"
    export_github_folder: str = "detectforge"
    # Quality gate thresholds (defaults are the evaluated setup).
    gate_min_evasion_resistance: float = Field(default=0.8, ge=0, le=1)
    gate_max_false_alarms: int = Field(default=0, ge=0)

    def model_call_budget(self, mode: str) -> int:
        """LLM requests allowed for one run: hardening ("harden") or writing ("write")."""
        return self.write_max_model_calls if mode == "write" else self.max_model_calls

    @property
    def runs_dir(self) -> Path:
        """Where agent runs, review decisions and approved rules are saved."""
        return self.data_dir / "runs"

    # LLM for the agent loop: any OpenAI-compatible endpoint. Default is OpenRouter's free tier;
    # for a local model use llm_base_url=http://localhost:11434/v1 (Ollama) and any non-empty key.
    llm_base_url: str = "https://openrouter.ai/api/v1"
    llm_api_key: SecretStr | None = Field(default=None, validation_alias="OPENROUTER_API_KEY")
    model: str = "nvidia/nemotron-3-ultra-550b-a55b:free"
    fallback_model: str | None = "google/gemma-4-31b-it:free"
    # Free-model requests the provider allows per day (OpenRouter: 50; 1000 once 10 credits were
    # ever purchased). Only used to show usage against the limit.
    daily_request_limit: int = Field(default=50, ge=1)
    llm_timeout_s: float = Field(default=120.0, gt=0)
    llm_max_retries: int = Field(default=3, ge=0)

    # Per-rule budgets for the agent loop.
    max_iterations: int = Field(default=5, ge=1, description="run_tuning_set calls per rule")
    # The defaults are the frozen evaluation setup: budgets are part of a run's setup key, so a clean
    # checkout must use the same values for its saved runs to match (tests/test_config.py pins them).
    max_model_calls: int = Field(default=10, ge=1, description="LLM requests per hardening run")
    # Writing a rule from scratch takes more steps than revising one (inspect, draft, test, fix).
    write_max_model_calls: int = Field(default=15, ge=1, description="LLM requests per written rule")
    max_tokens_per_rule: int = Field(default=400_000, ge=1_000, description="prompt + completion tokens")
    # Reasoning models spend hidden "thinking" tokens from this same allowance; at 4096 a dev run
    # was cut off mid-thought three times and returned empty answers.
    max_output_tokens: int = Field(default=16_384, ge=256, description="per LLM response")

    # Tracing (Langfuse): enabled when both keys are set. Cloud (free tier) or self-hosted URL.
    langfuse_host: str = Field(default="https://cloud.langfuse.com", validation_alias="LANGFUSE_HOST")
    langfuse_public_key: SecretStr | None = Field(default=None, validation_alias="LANGFUSE_PUBLIC_KEY")
    langfuse_secret_key: SecretStr | None = Field(default=None, validation_alias="LANGFUSE_SECRET_KEY")


@lru_cache
def get_settings() -> Settings:
    return Settings()
