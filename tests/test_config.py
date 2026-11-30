from detectforge.config import Settings


def test_settings_read_env_without_exposing_secrets(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test-not-real")
    monkeypatch.setenv("DETECTFORGE_MAX_ITERATIONS", "3")
    monkeypatch.setenv("DETECTFORGE_MODEL", "some/model:free")
    settings = Settings(_env_file=None)
    assert settings.max_iterations == 3 and settings.model == "some/model:free"
    assert settings.llm_api_key.get_secret_value() == "sk-test-not-real"
    assert "sk-test-not-real" not in repr(settings)


def test_local_model_is_configuration_only(monkeypatch):
    monkeypatch.setenv("DETECTFORGE_LLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("DETECTFORGE_FALLBACK_MODEL", "")
    settings = Settings(_env_file=None)
    assert settings.llm_base_url == "http://localhost:11434/v1"


def test_a_clean_checkout_reproduces_the_frozen_setup(monkeypatch):
    """Budgets and models are part of a run's setup key. If the defaults drift from the setup the
    committed runs used, a reviewer on a fresh clone sees those runs as missing and gets different
    numbers (found by a fresh-clone rerun: the hardening budget default was 20, the runs used 10)."""
    import json
    from pathlib import Path

    for name in list(__import__("os").environ):
        if name.startswith("DETECTFORGE_"):
            monkeypatch.delenv(name)
    settings = Settings(_env_file=None)
    runs = Path(__file__).resolve().parents[1] / "data" / "snapshot" / "runs"
    checked = 0
    for path in runs.glob("*.json"):
        if path.name.endswith(".review.json"):
            continue
        prov = json.loads(path.read_text(encoding="utf-8")).get("provenance") or {}
        version = prov.get("prompt_version")
        if version not in ("harden-v7", "write-v2") or prov["budgets"]["model_calls"] == 25:
            continue  # 25 = the dev budget ablation, run on purpose with a different budget
        mode = "write" if version.startswith("write") else "harden"
        assert prov["budgets"] == {
            "model_calls": settings.model_call_budget(mode),
            "tuning_runs": settings.max_iterations,
            "tokens": settings.max_tokens_per_rule,
            "output_tokens": settings.max_output_tokens,
        }, path.name
        assert (prov["model"], prov["fallback_model"]) == (settings.model, settings.fallback_model), path.name
        checked += 1
    assert checked > 100
