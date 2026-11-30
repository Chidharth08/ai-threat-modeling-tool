from dataclasses import dataclass, field
from enum import Enum


class Dataset(str, Enum):
    ATTACK = "attack"
    ATLAS = "atlas"
    CAPEC = "capec"
    CWE = "cwe"


class RecordType(str, Enum):
    TECHNIQUE = "technique"
    ATTACK_PATTERN = "attack_pattern"
    WEAKNESS = "weakness"


@dataclass(frozen=True)
class KnowledgeRecord:
    dataset: Dataset
    external_id: str
    name: str
    description: str
    record_type: RecordType
    active: bool
    revoked: bool
    source_version: str
    source_object_id: str

    @property
    def logical_id(self) -> str:
        """Stable identity across imports and source releases."""
        return f"{self.dataset.value}:{self.external_id}"


@dataclass(frozen=True)
class KnowledgeRelationship:
    source_logical_id: str
    target_logical_id: str
    relationship_type: str


@dataclass(frozen=True)
class ParsedDataset:
    dataset: Dataset
    source_version: str
    records: list[KnowledgeRecord]
    relationships: list[KnowledgeRelationship] = field(default_factory=list)
    skipped_record_ids: list[str] = field(default_factory=list)

