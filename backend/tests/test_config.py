from pathlib import Path

from app.config import Settings, load_environment


def test_default_generation_models_and_cost_guards(monkeypatch) -> None:
    for name in (
        "OPENROUTER_MODEL", "OPENROUTER_DFD_MODEL", "OPENROUTER_FALLBACK_MODEL", "OPENROUTER_MAX_COST_USD",
        "OPENROUTER_PROMPT_COST_PER_TOKEN", "OPENROUTER_COMPLETION_COST_PER_TOKEN",
        "OPENROUTER_DFD_PROMPT_COST_PER_TOKEN", "OPENROUTER_DFD_COMPLETION_COST_PER_TOKEN",
        "OPENROUTER_EVAL_PROMPT_COST_PER_TOKEN", "OPENROUTER_EVAL_COMPLETION_COST_PER_TOKEN",
        "OPENROUTER_THREAT_REASONING_EFFORT",
        "THREAT_ENUMERATION_REASONING_EFFORT", "THREAT_MAPPING_REASONING_EFFORT",
        "THREAT_MAPPING_MAX_OUTPUT_TOKENS", "THREAT_REVIEW_REASONING_EFFORT",
        "THREAT_REVIEW_MAX_OUTPUT_TOKENS",
        "THREAT_MAPPING_RETRY_MAX_OUTPUT_TOKENS", "THREAT_MAX_CONSECUTIVE_BUDGET_EXHAUSTIONS",
        "THREAT_MAX_RUN_COST_USD", "THREAT_MAX_CANDIDATES", "THREAT_PARALLEL_CALLS",
        "THREAT_GAP_CHECK_MAX", "THREAT_NEAR_DUPLICATE_SIMILARITY",
        "OPENROUTER_THREAT_PROVIDER_ORDER", "OPENROUTER_TIMEOUT_MS",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = Settings()
    assert settings.openrouter_model == "deepseek/deepseek-v4.1-flash"
    assert settings.openrouter_dfd_model == "qwen/qwen3.8-flash"
    assert settings.openrouter_fallback_model is None
    assert settings.openrouter_max_cost_usd == 0.30
    assert settings.openrouter_prompt_cost_per_token == 0.45e-6
    assert settings.openrouter_completion_cost_per_token == 1.8e-6
    assert settings.openrouter_dfd_prompt_cost_per_token == 0.15e-6
    assert settings.openrouter_dfd_completion_cost_per_token == 0.5e-6
    assert settings.openrouter_eval_prompt_cost_per_token == 0.1e-6
    assert settings.openrouter_eval_completion_cost_per_token == 0.5e-6
    assert settings.openrouter_threat_reasoning_effort == "high"
    assert settings.threat_enumeration_reasoning_effort == "medium"
    assert settings.threat_enumeration_max_output_tokens == 32768
    assert settings.threat_enumeration_batch_size == 4
    assert settings.threat_mapping_reasoning_effort == "high"
    assert settings.threat_mapping_max_output_tokens == 32768
    assert settings.threat_mapping_retry_max_output_tokens == 65536
    assert settings.threat_max_consecutive_budget_exhaustions == 3
    assert settings.threat_max_run_cost_usd == 5.0
    assert settings.threat_review_reasoning_effort == "medium"
    assert settings.threat_review_max_output_tokens == 8192
    assert settings.threat_max_candidates == 40
    assert settings.threat_parallel_calls == 4
    assert settings.threat_gap_check_max == 5
    assert settings.threat_near_duplicate_similarity == 0.80
    assert settings.openrouter_threat_provider_order == ("DeepInfra", "Fireworks", "Together")
    assert settings.openrouter_timeout_ms == 240000


def test_load_environment_reads_dotenv_without_overriding_process_values(
    tmp_path: Path, monkeypatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENROUTER_API_KEY=file-key\n"
        "OPENROUTER_MODEL=file-model\n"
        "OPENROUTER_DFD_MODEL=file-dfd-model\n"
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
    monkeypatch.delenv("OPENROUTER_DFD_MODEL", raising=False)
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
    assert settings.openrouter_dfd_model == "file-dfd-model"
    assert settings.openrouter_fallback_model == "file-fallback"
    assert settings.openrouter_timeout_ms == 1234
    assert settings.openrouter_max_output_tokens == 4321
    assert settings.openrouter_max_cost_usd == 0.12
    assert settings.openrouter_prompt_cost_per_token == 0.0001
    assert settings.openrouter_completion_cost_per_token == 0.0002
    assert settings.provider_retry_delay_seconds == 0.25
