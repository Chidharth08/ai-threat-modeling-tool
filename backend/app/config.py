from dataclasses import dataclass
from dataclasses import field
import os
from pathlib import Path

from dotenv import load_dotenv


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def load_environment(path: Path = REPOSITORY_ROOT / ".env") -> None:
    """Load local development settings without replacing shell variables."""
    load_dotenv(dotenv_path=path, override=False)


load_environment()


@dataclass(frozen=True)
class Settings:
    database_path: Path = Path(".data/app.sqlite3")
    upload_dir: Path = Path(".data/uploads")
    evaluation_capture_dir: Path | None = field(
        default_factory=lambda: Path(os.getenv("EVALUATION_CAPTURE_DIR")) if os.getenv("EVALUATION_CAPTURE_DIR") else None
    )
    max_upload_bytes: int = 10 * 1024 * 1024
    max_extracted_chars: int = 500_000
    docling_max_pages: int = field(
        default_factory=lambda: int(os.getenv("DOCLING_MAX_PAGES", "20"))
    )
    docling_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("DOCLING_TIMEOUT_SECONDS", "300"))
    )
    docling_images_scale: float = field(
        default_factory=lambda: float(os.getenv("DOCLING_IMAGES_SCALE", "2.0"))
    )
    max_extracted_image_assets: int = field(
        default_factory=lambda: int(os.getenv("DOCLING_MAX_IMAGE_ASSETS", "12"))
    )
    max_extracted_image_bytes: int = field(
        default_factory=lambda: int(
            os.getenv("DOCLING_MAX_IMAGE_BYTES", str(12 * 1024 * 1024))
        )
    )
    max_dfd_prompt_chars: int = 300_000
    max_multimodal_request_bytes: int = 18 * 1024 * 1024
    openrouter_model: str = field(
        default_factory=lambda: os.getenv("OPENROUTER_MODEL", "deepseek/deepseek-v4.1-flash")
    )
    openrouter_dfd_model: str = field(
        default_factory=lambda: os.getenv("OPENROUTER_DFD_MODEL", "qwen/qwen3.8-flash")
    )
    openrouter_fallback_model: str | None = field(
        default_factory=lambda: os.getenv("OPENROUTER_FALLBACK_MODEL") or None
    )
    openrouter_api_key: str | None = field(
        default_factory=lambda: os.getenv("OPENROUTER_API_KEY")
    )
    openrouter_timeout_ms: int = field(
        default_factory=lambda: int(os.getenv("OPENROUTER_TIMEOUT_MS", "240000"))
    )
    openrouter_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("OPENROUTER_MAX_OUTPUT_TOKENS", "8192"))
    )
    openrouter_temperature: float | None = field(
        default_factory=lambda: float(os.environ["OPENROUTER_TEMPERATURE"])
        if os.getenv("OPENROUTER_TEMPERATURE") else None
    )
    openrouter_threat_reasoning_effort: str | None = field(
        default_factory=lambda: os.getenv("OPENROUTER_THREAT_REASONING_EFFORT", "high") or None
    )
    threat_enumeration_reasoning_effort: str = field(
        default_factory=lambda: os.getenv("THREAT_ENUMERATION_REASONING_EFFORT", "medium")
    )
    threat_enumeration_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("THREAT_ENUMERATION_MAX_OUTPUT_TOKENS", "32768"))
    )
    threat_enumeration_batch_size: int = field(
        default_factory=lambda: int(os.getenv("THREAT_ENUMERATION_BATCH_SIZE", "4"))
    )
    threat_mapping_reasoning_effort: str = field(
        default_factory=lambda: os.getenv("THREAT_MAPPING_REASONING_EFFORT", "high")
    )
    threat_mapping_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("THREAT_MAPPING_MAX_OUTPUT_TOKENS", "32768"))
    )
    threat_mapping_retry_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("THREAT_MAPPING_RETRY_MAX_OUTPUT_TOKENS", "65536"))
    )
    threat_max_consecutive_budget_exhaustions: int = field(
        default_factory=lambda: int(os.getenv("THREAT_MAX_CONSECUTIVE_BUDGET_EXHAUSTIONS", "3"))
    )
    threat_max_run_cost_usd: float = field(
        default_factory=lambda: float(os.getenv("THREAT_MAX_RUN_COST_USD", "5.00"))
    )
    threat_review_reasoning_effort: str = field(
        default_factory=lambda: os.getenv("THREAT_REVIEW_REASONING_EFFORT", "medium")
    )
    threat_review_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("THREAT_REVIEW_MAX_OUTPUT_TOKENS", "8192"))
    )
    threat_max_candidates: int = field(
        default_factory=lambda: int(os.getenv("THREAT_MAX_CANDIDATES", "40"))
    )
    threat_parallel_calls: int = field(
        default_factory=lambda: int(os.getenv("THREAT_PARALLEL_CALLS", "4"))
    )
    # ADR 0023: one gap-check call may add up to this many missing threats (0 disables it).
    threat_gap_check_max: int = field(
        default_factory=lambda: int(os.getenv("THREAT_GAP_CHECK_MAX", "5"))
    )
    # ADR 0023: cosine similarity at which a later candidate on a related target is a near-duplicate.
    threat_near_duplicate_similarity: float = field(
        default_factory=lambda: float(os.getenv("THREAT_NEAR_DUPLICATE_SIMILARITY", "0.80"))
    )
    openrouter_threat_provider_order: tuple[str, ...] = field(
        default_factory=lambda: tuple(part.strip() for part in
                                      os.getenv("OPENROUTER_THREAT_PROVIDER_ORDER", "DeepInfra,Fireworks,Together").split(",")
                                      if part.strip())
    )
    threat_mapping_batch_size: int = field(
        default_factory=lambda: int(os.getenv("THREAT_MAPPING_BATCH_SIZE", "1"))
    )
    threat_max_excluded_fraction: float = field(
        default_factory=lambda: float(os.getenv("THREAT_MAX_EXCLUDED_FRACTION", "0.20"))
    )
    threat_checkpoint_dir: Path = field(
        default_factory=lambda: Path(os.getenv("THREAT_CHECKPOINT_DIR", ".data/generation-checkpoints"))
    )
    openrouter_max_cost_usd: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_MAX_COST_USD", "0.30"))
    )
    openrouter_prompt_cost_per_token: float = field(
        default_factory=lambda: float(
            os.getenv("OPENROUTER_PROMPT_COST_PER_TOKEN", "0.00000045")
        )
    )
    openrouter_completion_cost_per_token: float = field(
        default_factory=lambda: float(
            os.getenv("OPENROUTER_COMPLETION_COST_PER_TOKEN", "0.0000018")
        )
    )
    openrouter_dfd_prompt_cost_per_token: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_DFD_PROMPT_COST_PER_TOKEN", "0.00000015"))
    )
    openrouter_dfd_completion_cost_per_token: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_DFD_COMPLETION_COST_PER_TOKEN", "0.0000005"))
    )
    openrouter_eval_prompt_cost_per_token: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_EVAL_PROMPT_COST_PER_TOKEN", "0.0000001"))
    )
    openrouter_eval_completion_cost_per_token: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_EVAL_COMPLETION_COST_PER_TOKEN", "0.0000005"))
    )
    openrouter_embedding_model: str = field(
        default_factory=lambda: os.getenv(
            "OPENROUTER_EMBEDDING_MODEL", "openai/text-embedding-3-small"
        )
    )
    openrouter_embedding_dimensions: int = field(
        default_factory=lambda: int(os.getenv("OPENROUTER_EMBEDDING_DIMENSIONS", "1536"))
    )
    provider_retry_delay_seconds: float = field(
        default_factory=lambda: float(os.getenv("PROVIDER_RETRY_DELAY_SECONDS", "2"))
    )
    neo4j_uri: str = field(
        default_factory=lambda: os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687")
    )
    neo4j_database: str = field(
        default_factory=lambda: os.getenv("NEO4J_DATABASE", "neo4j")
    )
    neo4j_runtime_username: str = field(
        default_factory=lambda: os.getenv("NEO4J_RUNTIME_USERNAME", "neo4j")
    )
    neo4j_runtime_password: str | None = field(
        default_factory=lambda: os.getenv("NEO4J_RUNTIME_PASSWORD")
    )
    neo4j_import_username: str = field(
        default_factory=lambda: os.getenv("NEO4J_IMPORT_USERNAME", "neo4j")
    )
    neo4j_import_password: str | None = field(
        default_factory=lambda: os.getenv("NEO4J_IMPORT_PASSWORD")
    )
    neo4j_fulltext_index: str = field(
        default_factory=lambda: os.getenv("NEO4J_FULLTEXT_INDEX", "knowledge_fulltext")
    )
    neo4j_vector_index: str = field(
        default_factory=lambda: os.getenv("NEO4J_VECTOR_INDEX", "knowledge_vector")
    )
    knowledge_lexical_limit: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_LEXICAL_LIMIT", "20"))
    )
    knowledge_vector_limit: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_VECTOR_LIMIT", "20"))
    )
    knowledge_seed_limit: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_SEED_LIMIT", "8"))
    )
    knowledge_evidence_limit: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_EVIDENCE_LIMIT", "40"))
    )
    knowledge_edge_limit: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_EDGE_LIMIT", "80"))
    )
    knowledge_rrf_constant: int = field(
        default_factory=lambda: int(os.getenv("KNOWLEDGE_RRF_CONSTANT", "60"))
    )
    knowledge_relationship_allowlist: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            item.strip()
            for item in os.getenv(
                "KNOWLEDGE_RELATIONSHIP_ALLOWLIST",
                "related-to,subtechnique-of,child-of,parent-of,peer-of,can-precede,can-follow,can-also-be,overlaps,requires,starts-with,mitigates,uses",
            ).split(",")
            if item.strip()
        )
    )

    def prepare(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.upload_dir.mkdir(parents=True, exist_ok=True)
