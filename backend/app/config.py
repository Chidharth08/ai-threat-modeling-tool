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
        default_factory=lambda: os.getenv("OPENROUTER_MODEL", "openai/gpt-5.4-mini")
    )
    openrouter_fallback_model: str = field(
        default_factory=lambda: os.getenv(
            "OPENROUTER_FALLBACK_MODEL", "deepseek/deepseek-v4.1-flash-1017"
        )
    )
    openrouter_api_key: str | None = field(
        default_factory=lambda: os.getenv("OPENROUTER_API_KEY")
    )
    openrouter_timeout_ms: int = field(
        default_factory=lambda: int(os.getenv("OPENROUTER_TIMEOUT_MS", "75000"))
    )
    openrouter_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("OPENROUTER_MAX_OUTPUT_TOKENS", "8192"))
    )
    openrouter_max_cost_usd: float = field(
        default_factory=lambda: float(os.getenv("OPENROUTER_MAX_COST_USD", "0.05"))
    )
    openrouter_prompt_cost_per_token: float = field(
        default_factory=lambda: float(
            os.getenv("OPENROUTER_PROMPT_COST_PER_TOKEN", "0.000000065")
        )
    )
    openrouter_completion_cost_per_token: float = field(
        default_factory=lambda: float(
            os.getenv("OPENROUTER_COMPLETION_COST_PER_TOKEN", "0.00000026")
        )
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
