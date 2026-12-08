from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from app.providers.base import StructuredProvider

from .importing import EMBEDDING_DIMENSIONS, EMBEDDING_MODEL
from .models import Dataset, RecordType


class RetrievalError(RuntimeError):
    pass


class SearchSeedType(str, Enum):
    THREAT_CONTEXT = "threat_context"
    ATTACK_TECHNIQUE = "attack_technique"
    ATLAS_TECHNIQUE = "atlas_technique"
    ATTACK_PATTERN = "attack_pattern"
    WEAKNESS = "weakness"


class RetrievalMode(str, Enum):
    LEXICAL = "fulltext_seeds"
    VECTOR = "vector_seeds"
    VECTOR_EXPANDED = "vector_seeds_plus_one_hop"
    HYBRID = "hybrid_seeds"
    HYBRID_EXPANDED = "hybrid_seeds_plus_one_hop"

    @property
    def uses_lexical(self) -> bool:
        return self in {
            RetrievalMode.LEXICAL,
            RetrievalMode.HYBRID,
            RetrievalMode.HYBRID_EXPANDED,
        }

    @property
    def uses_vector(self) -> bool:
        return self is not RetrievalMode.LEXICAL

    @property
    def expands(self) -> bool:
        return self in {
            RetrievalMode.VECTOR_EXPANDED,
            RetrievalMode.HYBRID_EXPANDED,
        }


SEED_DATASETS: dict[SearchSeedType, frozenset[Dataset]] = {
    SearchSeedType.THREAT_CONTEXT: frozenset(Dataset),
    SearchSeedType.ATTACK_TECHNIQUE: frozenset({Dataset.ATTACK}),
    SearchSeedType.ATLAS_TECHNIQUE: frozenset({Dataset.ATLAS}),
    SearchSeedType.ATTACK_PATTERN: frozenset({Dataset.CAPEC}),
    SearchSeedType.WEAKNESS: frozenset({Dataset.CWE}),
}


@dataclass(frozen=True)
class SearchRequest:
    query: str
    seed_type: SearchSeedType
    datasets: frozenset[Dataset] | None = None

    def __post_init__(self) -> None:
        if not self.query.strip():
            raise ValueError("Knowledge search query is required")
        allowed = SEED_DATASETS[self.seed_type]
        if self.datasets is not None:
            if not self.datasets or not self.datasets.issubset(allowed):
                raise ValueError("Dataset filter is incompatible with the search seed type")

    @property
    def effective_datasets(self) -> frozenset[Dataset]:
        return self.datasets if self.datasets is not None else SEED_DATASETS[self.seed_type]


@dataclass(frozen=True)
class SearchSettings:
    lexical_limit: int = 20
    vector_limit: int = 20
    seed_limit: int = 8
    evidence_limit: int = 40
    edge_limit: int = 80
    rrf_constant: int = 60
    relationship_allowlist: frozenset[str] = frozenset(
        {
            "related-to", "subtechnique-of", "child-of", "parent-of",
            "peer-of", "can-precede", "can-follow", "can-also-be", "overlaps",
            "requires", "starts-with", "mitigates", "uses",
        }
    )

    def __post_init__(self) -> None:
        values = (
            self.lexical_limit,
            self.vector_limit,
            self.seed_limit,
            self.evidence_limit,
            self.edge_limit,
            self.rrf_constant,
        )
        if any(value < 1 for value in values):
            raise ValueError("Knowledge retrieval limits and RRF constant must be positive")
        if self.seed_limit > self.evidence_limit:
            raise ValueError("Seed limit cannot exceed the final evidence limit")
        if not self.relationship_allowlist:
            raise ValueError("Relationship allowlist cannot be empty")


@dataclass(frozen=True)
class GraphSearchRecord:
    logical_id: str
    dataset: Dataset
    external_id: str
    name: str
    description: str
    record_type: RecordType
    active: bool
    revoked: bool
    source_version: str
    score: float
    import_id: str | None = None
    source_object_id: str | None = None


@dataclass(frozen=True)
class RelationshipContext:
    seed_logical_id: str | None
    relationship_type: str
    direction: str
    source_logical_id: str | None = None
    target_logical_id: str | None = None
    discovery_stage: str = "seed_expansion"


@dataclass(frozen=True)
class ExpandedRecord:
    record: GraphSearchRecord
    context: RelationshipContext


@dataclass(frozen=True)
class KnowledgeEvidence:
    logical_id: str
    dataset: Dataset
    external_id: str
    name: str
    description: str
    record_type: RecordType
    active: bool
    revoked: bool
    source_version: str
    fused_score: float
    retrieval_sources: tuple[str, ...]
    relationship_context: tuple[RelationshipContext, ...] = field(default_factory=tuple)
    import_id: str | None = None
    source_object_id: str | None = None


@dataclass(frozen=True)
class RankedCandidateTrace:
    logical_id: str
    lexical_rank: int | None
    lexical_score: float | None
    vector_rank: int | None
    vector_score: float | None
    fused_rank: int
    fused_score: float
    selected: bool


@dataclass(frozen=True)
class RetrievalTrace:
    query: str
    datasets: tuple[str, ...]
    candidates: tuple[RankedCandidateTrace, ...]


@dataclass(frozen=True)
class RetrievalResult:
    evidence: tuple[KnowledgeEvidence, ...]
    trace: RetrievalTrace


class RuntimeGraphStore(Protocol):
    def lexical_search(
        self, query: str, datasets: frozenset[Dataset], limit: int
    ) -> list[GraphSearchRecord]: ...

    def vector_search(
        self, vector: list[float], datasets: frozenset[Dataset], limit: int
    ) -> list[GraphSearchRecord]: ...

    def expand_one_hop(
        self,
        seed_logical_ids: list[str],
        relationship_types: frozenset[str],
        limit: int,
        query_vector: list[float] | None = None,
    ) -> list[ExpandedRecord]:
        """Neighbors carry their cosine similarity to query_vector as score (0.0 without one)."""
        ...

    def relationships_within(
        self,
        logical_ids: list[str],
        relationship_types: frozenset[str],
        limit: int,
    ) -> list[ExpandedRecord]: ...


def _rrf(
    lexical: list[GraphSearchRecord],
    vector: list[GraphSearchRecord],
    constant: int,
) -> list[tuple[GraphSearchRecord, float, tuple[str, ...]]]:
    records: dict[str, GraphSearchRecord] = {}
    scores: dict[str, float] = {}
    sources: dict[str, set[str]] = {}
    for source_name, ranked in (("lexical", lexical), ("vector", vector)):
        seen: set[str] = set()
        for rank, record in enumerate(ranked, start=1):
            if record.logical_id in seen:
                continue
            seen.add(record.logical_id)
            records.setdefault(record.logical_id, record)
            scores[record.logical_id] = scores.get(record.logical_id, 0.0) + 1.0 / (
                constant + rank
            )
            sources.setdefault(record.logical_id, set()).add(source_name)
    return [
        (records[logical_id], scores[logical_id], tuple(sorted(sources[logical_id])))
        for logical_id in sorted(records, key=lambda item: (-scores[item], item))
    ]


def _eligible(record: GraphSearchRecord) -> bool:
    return record.active and not record.revoked


def _select_expanded_records(
    expanded: list[ExpandedRecord],
    existing_ids: set[str],
    limit: int,
) -> list[ExpandedRecord]:
    """Round-robin across seed/relationship buckets before applying the node cap."""
    buckets: dict[tuple[str, str, str], list[ExpandedRecord]] = {}
    for item in expanded:
        if not _eligible(item.record):
            continue
        key = (
            item.context.seed_logical_id or "",
            item.context.relationship_type,
            item.context.direction,
        )
        buckets.setdefault(key, []).append(item)
    for values in buckets.values():
        # Most query-similar neighbor first; identifier order only breaks ties.
        values.sort(key=lambda item: (-item.record.score, item.record.logical_id))

    selected: list[ExpandedRecord] = []
    seen = set(existing_ids)
    while len(selected) < limit:
        progressed = False
        for key in sorted(buckets):
            values = buckets[key]
            while values and values[0].record.logical_id in seen:
                values.pop(0)
            if not values:
                continue
            item = values.pop(0)
            selected.append(item)
            seen.add(item.record.logical_id)
            progressed = True
            if len(selected) == limit:
                break
        if not progressed:
            break
    return selected


def _retrieve_evidence_result(
    request: SearchRequest,
    provider: StructuredProvider,
    graph: RuntimeGraphStore,
    settings: SearchSettings = SearchSettings(),
    *,
    mode: RetrievalMode = RetrievalMode.HYBRID_EXPANDED,
) -> RetrievalResult:
    datasets = request.effective_datasets
    lexical = (
        graph.lexical_search(request.query.strip(), datasets, settings.lexical_limit)
        if mode.uses_lexical
        else []
    )
    lexical = [item for item in lexical if _eligible(item)]
    vector: list[GraphSearchRecord] = []
    query_vector: list[float] | None = None
    if mode.uses_vector:
        embedding = provider.embed([request.query.strip()], "search_query")
        if (
            embedding.model != EMBEDDING_MODEL
            or embedding.dimensions != EMBEDDING_DIMENSIONS
        ):
            raise RetrievalError("Query embedding does not match the knowledge index contract")
        if len(embedding.vectors) != 1:
            raise RetrievalError("Query embedding must return exactly one vector")
        query_vector = embedding.vectors[0]
        vector = graph.vector_search(
            query_vector, datasets, settings.vector_limit
        )
        vector = [item for item in vector if _eligible(item)]
    fused = _rrf(lexical, vector, settings.rrf_constant)
    seeds = fused[: settings.seed_limit]
    lexical_positions = {
        item.logical_id: (rank, item.score)
        for rank, item in enumerate(lexical, start=1)
    }
    vector_positions = {
        item.logical_id: (rank, item.score)
        for rank, item in enumerate(vector, start=1)
    }
    candidate_trace = tuple(
        RankedCandidateTrace(
            logical_id=record.logical_id,
            lexical_rank=(lexical_positions.get(record.logical_id) or (None, None))[0],
            lexical_score=(lexical_positions.get(record.logical_id) or (None, None))[1],
            vector_rank=(vector_positions.get(record.logical_id) or (None, None))[0],
            vector_score=(vector_positions.get(record.logical_id) or (None, None))[1],
            fused_rank=fused_rank,
            fused_score=score,
            selected=fused_rank <= settings.seed_limit,
        )
        for fused_rank, (record, score, _) in enumerate(fused, start=1)
    )
    seed_ids = [record.logical_id for record, _, _ in seeds]
    expanded = (
        graph.expand_one_hop(
            seed_ids,
            settings.relationship_allowlist,
            settings.edge_limit,
            query_vector=query_vector,
        )
        if seed_ids and mode.expands
        else []
    )

    evidence: dict[str, KnowledgeEvidence] = {}
    for record, score, sources in seeds:
        evidence[record.logical_id] = KnowledgeEvidence(
            logical_id=record.logical_id,
            dataset=record.dataset,
            external_id=record.external_id,
            name=record.name,
            description=record.description,
            record_type=record.record_type,
            active=record.active,
            revoked=record.revoked,
            source_version=record.source_version,
            fused_score=score,
            retrieval_sources=sources,
            import_id=record.import_id,
            source_object_id=record.source_object_id,
        )
    selected_expanded = _select_expanded_records(
        expanded,
        set(seed_ids),
        max(settings.evidence_limit - len(seed_ids), 0),
    )
    for item in selected_expanded:
        if item.record.logical_id not in evidence:
            record = item.record
            evidence[record.logical_id] = KnowledgeEvidence(
                logical_id=record.logical_id,
                dataset=record.dataset,
                external_id=record.external_id,
                name=record.name,
                description=record.description,
                record_type=record.record_type,
                active=record.active,
                revoked=record.revoked,
                source_version=record.source_version,
                fused_score=0.0,
                retrieval_sources=("neighbor",),
                import_id=record.import_id,
                source_object_id=record.source_object_id,
            )
    ordered_ids = [record.logical_id for record, _, _ in seeds]
    neighbor_scores = {item.record.logical_id: item.record.score for item in selected_expanded}
    ordered_ids.extend(sorted(set(evidence) - set(ordered_ids),
                              key=lambda logical_id: (-neighbor_scores.get(logical_id, 0.0), logical_id)))
    final_ids = ordered_ids[: settings.evidence_limit]
    contexts: dict[str, list[RelationshipContext]] = {}
    induced_edges = (
        graph.relationships_within(
            final_ids,
            settings.relationship_allowlist,
            settings.edge_limit,
        )
        if final_ids and mode.expands
        else []
    )
    for edge in induced_edges:
        contexts.setdefault(edge.record.logical_id, []).append(edge.context)
    for values in contexts.values():
        values.sort(
            key=lambda context: (
                context.source_logical_id or "",
                context.relationship_type,
                context.target_logical_id or "",
                context.direction,
            )
        )
    result: list[KnowledgeEvidence] = []
    for logical_id in final_ids:
        item = evidence[logical_id]
        item_contexts = tuple(contexts.get(logical_id, ()))
        result.append(
            KnowledgeEvidence(
                **{
                    **item.__dict__,
                    "relationship_context": item_contexts,
                }
            )
        )
    return RetrievalResult(
        tuple(result),
        RetrievalTrace(
            query=request.query.strip(),
            datasets=tuple(sorted(item.value for item in datasets)),
            candidates=candidate_trace,
        ),
    )


def retrieve_evidence(
    request: SearchRequest,
    provider: StructuredProvider,
    graph: RuntimeGraphStore,
    settings: SearchSettings = SearchSettings(),
    *,
    mode: RetrievalMode = RetrievalMode.HYBRID_EXPANDED,
) -> list[KnowledgeEvidence]:
    return list(
        _retrieve_evidence_result(
            request, provider, graph, settings, mode=mode
        ).evidence
    )


def retrieve_evidence_with_trace(
    request: SearchRequest,
    provider: StructuredProvider,
    graph: RuntimeGraphStore,
    settings: SearchSettings = SearchSettings(),
    *,
    mode: RetrievalMode = RetrievalMode.HYBRID_EXPANDED,
) -> RetrievalResult:
    return _retrieve_evidence_result(request, provider, graph, settings, mode=mode)
