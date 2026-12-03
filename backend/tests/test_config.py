from pathlib import Path

from app.config import Settings, load_environment


def test_default_primary_model_and_cost_guard_match_frontier_pricing(monkeypatch) -> None:
    for name in (
        "OPENROUTER_MODEL", "OPENROUTER_MAX_COST_USD",
        "OPENROUTER_PROMPT_COST_PER_TOKEN", "OPENROUTER_COMPLETION_COST_PER_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = Settings()
    assert settings.openrouter_model == "openai/gpt-5.4"
    assert settings.openrouter_max_cost_usd == 0.30
    assert settings.openrouter_prompt_cost_per_token == 2.5e-6
    assert settings.openrouter_completion_cost_per_token == 15e-6


def test_load_environment_reads_dotenv_without_overriding_process_values(
    tmp_path: Path, monkeypatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENROUTER_API_KEY=file-key\n"
        "OPENROUTER_MODEL=file-model\n"
        "OPENROUTER_FALLBACK_MODEL=file-fallback\n"
        "OPENROUTER_TIMEOUT_MS=1234\n"
        "OPENROUTER_MAX_OUTPUT_TOKENS=4321\n"
        "OPENROUTER_MAX_COST_USD=0.12\n"
        "OPENROUTER_PROMPT_COST_PER_TOKEN=0.0001\n"
        "OPENROUTER_COMPLETION_COST_PER_TOKEN=0.0002\n"
        "PROVIDER_RETRY_DELAY_SECONDS=0.25\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_TIMEOUT_MS", raising=False)
    monkeypatch.delenv("OPENROUTER_FALLBACK_MODEL", raising=False)
    monkeypatch.delenv("OPENROUTER_MAX_OUTPUT_TOKENS", raising=False)
    monkeypatch.delenv("OPENROUTER_MAX_COST_USD", raising=False)
    monkeypatch.delenv("OPENROUTER_PROMPT_COST_PER_TOKEN", raising=False)
    monkeypatch.delenv("OPENROUTER_COMPLETION_COST_PER_TOKEN", raising=False)
    monkeypatch.delenv("PROVIDER_RETRY_DELAY_SECONDS", raising=False)
    monkeypatch.setenv("OPENROUTER_MODEL", "shell-model")

    load_environment(env_file)
    settings = Settings()

    assert settings.openrouter_api_key == "file-key"
    assert settings.openrouter_model == "shell-model"
    assert settings.openrouter_fallback_model == "file-fallback"
    assert settings.openrouter_timeout_ms == 1234
    assert settings.openrouter_max_output_tokens == 4321
    assert settings.openrouter_max_cost_usd == 0.12
    assert settings.openrouter_prompt_cost_per_token == 0.0001
    assert settings.openrouter_completion_cost_per_token == 0.0002
    assert settings.provider_retry_delay_seconds == 0.25
