"""Small deterministic retrieval-level GraphRAG evaluation harness.

Gold labels are loaded from reviewed fixtures. This module never derives labels
from retrieval output and does not score model-generated threat mappings.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from statistics import fmean
from typing import Any, Callable, Protocol

from .models import Dataset
from .retrieval import (
    KnowledgeEvidence,
    RankedCandidateTrace,
    RetrievalMode,
    RetrievalResult,
    RetrievalTrace,
    SearchSeedType,
)


class EvaluationError(ValueError):
    pass


@dataclass(frozen=True)
class GoldEdge:
    source_id: str
    relationship_type: str
    target_id: str

    @property
    def label(self) -> str:
        return f"{self.source_id} --{self.relationship_type}--> {self.target_id}"


@dataclass(frozen=True)
class EvaluationCase:
    case_id: str
    system_type: str
    dfd_context: dict[str, Any]
    threat_scenario: str
    seed_type: str
    dataset_filters: tuple[str, ...]
    mandatory_seed_ids: tuple[str, ...]
    acceptable_seed_ids: tuple[str, ...]
    required_evidence_node_ids: tuple[str, ...]
    required_edges: tuple[GoldEdge, ...]
    excluded_ids: tuple[str, ...]
    expected_no_mapping: bool
    rationale: str
    reviewer: str
    status: str
    source_dataset_versions: dict[str, str]
    source_refs: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.case_id or not self.threat_scenario.strip() or not self.rationale.strip():
            raise EvaluationError("Every evaluation case needs an ID, scenario, and rationale")
        try:
            SearchSeedType(self.seed_type)
            datasets = tuple(Dataset(item) for item in self.dataset_filters)
        except ValueError as error:
            raise EvaluationError(f"Case {self.case_id} has an invalid seed type or dataset") from error
        if not datasets:
            raise EvaluationError(f"Case {self.case_id} requires dataset filters")
        if self.expected_no_mapping and (
            self.mandatory_seed_ids or self.acceptable_seed_ids
        ):
            raise EvaluationError(
                f"Case {self.case_id} is no-mapping but contains expected seed IDs"
            )
        positive_ids = (
            set(self.mandatory_seed_ids)
            | set(self.acceptable_seed_ids)
            | set(self.required_evidence_node_ids)
        )
        if positive_ids & set(self.excluded_ids):
            raise EvaluationError(
                f"Case {self.case_id} labels an ID both relevant and excluded"
            )
        missing_versions = set(self.dataset_filters) - set(self.source_dataset_versions)
        if missing_versions:
            raise EvaluationError(
                f"Case {self.case_id} lacks pinned versions for {sorted(missing_versions)}"
            )


@dataclass(frozen=True)
class EvaluationSuite:
    schema_version: str
    suite_id: str
    cases: tuple[EvaluationCase, ...]


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    mode: str
    query: str
    dataset_filters: tuple[str, ...]
    ranked_candidates: tuple[RankedCandidateTrace, ...]
    review_status: str
    expected_no_mapping: bool
    seed_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    seed_recall_at_5: float | None
    seed_recall_hits: int
    seed_recall_denominator: int
    reciprocal_rank: float | None
    required_node_coverage: float | None
    required_node_hits: int
    required_node_denominator: int
    required_edge_coverage: float | None
    required_edge_hits: int
    required_edge_denominator: int
    required_edge_labels: tuple[str, ...]
    missing_required_seed_ids: tuple[str, ...]
    missing_required_node_ids: tuple[str, ...]
    unsupported_edges: tuple[str, ...]
    excluded_hits: tuple[str, ...]
    evidence_size: int
    labeled_relevant_count: int
    explicitly_irrelevant_count: int
    unlabeled_count: int
    adjudicated_evidence_precision: float | None
    evidence_label_coverage: float | None
    node_provenance_completeness: float | None
    node_provenance_complete: int
    node_provenance_denominator: int
    edge_provenance_completeness: float | None
    edge_provenance_complete: int
    edge_provenance_denominator: int
    expansion_only_ids: tuple[str, ...]
    unadjudicated_expansion_ids: tuple[str, ...]
    evidence_precision_conclusion_ready: bool
    missing_provenance: tuple[str, ...]
    invalid_graph_records: tuple[str, ...]


@dataclass(frozen=True)
class ModeAggregate:
    mode: str
    case_count: int
    seed_recall_case_count: int
    macro_seed_recall_at_5: float | None
    mrr_case_count: int
    macro_mrr: float | None
    node_coverage_case_count: int
    macro_required_node_coverage: float | None
    edge_coverage_case_count: int
    macro_required_edge_coverage: float | None
    precision_case_count: int
    macro_adjudicated_evidence_precision: float | None
    label_coverage_case_count: int
    macro_evidence_label_coverage: float | None
    node_provenance_case_count: int
    macro_node_provenance_completeness: float | None
    edge_provenance_case_count: int
    macro_edge_provenance_completeness: float | None
    total_evidence_records: int
    total_labeled_relevant: int
    total_explicitly_irrelevant: int
    total_unlabeled: int


@dataclass(frozen=True)
class EvaluationResult:
    schema_version: str
    suite_id: str
    settings: dict[str, Any]
    cases: tuple[CaseResult, ...]
    aggregates: tuple[ModeAggregate, ...]
    mapping_evaluation: None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class FutureMappingScorer(Protocol):
    """Checkpoint-D extension point; intentionally unused by this harness."""

    def score(
        self,
        case: EvaluationCase,
        selected_ids: tuple[str, ...],
        no_mapping_selected: bool,
    ) -> dict[str, Any]: ...


QUERY_TEMPLATE_VERSION = "1"


def build_case_query(case: EvaluationCase) -> str:
    """Build the stable retrieval query; changing this requires a new template version."""
    context = case.dfd_context.get("summary") or case.dfd_context.get("reference")
    if not isinstance(context, str) or not context.strip():
        raise EvaluationError(f"Case {case.case_id} needs DFD context or a reference")
    return (
        f"System type: {case.system_type}\n"
        f"DFD context: {context.strip()}\n"
        f"Threat scenario: {case.threat_scenario.strip()}"
    )


def _strings(value: Any, field: str, case_id: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise EvaluationError(f"Case {case_id} field {field} must be a string list")
    if len(value) != len(set(value)):
        raise EvaluationError(f"Case {case_id} field {field} contains duplicates")
    return tuple(value)


def load_evaluation_suite(path: Path) -> EvaluationSuite:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise EvaluationError(f"Cannot read evaluation fixture: {path}") from error
    if payload.get("schema_version") != "1" or not isinstance(payload.get("cases"), list):
        raise EvaluationError("Evaluation fixture must use schema_version 1 and contain cases")
    cases = []
    for raw in payload["cases"]:
        case_id = str(raw.get("case_id", ""))
        edges = tuple(
            GoldEdge(edge["source_id"], edge["relationship_type"], edge["target_id"])
            for edge in raw.get("required_edges", [])
        )
        try:
            cases.append(
                EvaluationCase(
                    case_id=case_id,
                    system_type=raw["system_type"],
                    dfd_context=raw["dfd_context"],
                    threat_scenario=raw["threat_scenario"],
                    seed_type=raw["seed_type"],
                    dataset_filters=_strings(raw["dataset_filters"], "dataset_filters", case_id),
                    mandatory_seed_ids=_strings(raw["mandatory_seed_ids"], "mandatory_seed_ids", case_id),
                    acceptable_seed_ids=_strings(raw["acceptable_seed_ids"], "acceptable_seed_ids", case_id),
                    required_evidence_node_ids=_strings(raw["required_evidence_node_ids"], "required_evidence_node_ids", case_id),
                    required_edges=edges,
                    excluded_ids=_strings(raw["excluded_ids"], "excluded_ids", case_id),
                    expected_no_mapping=bool(raw["expected_no_mapping"]),
                    rationale=raw["rationale"],
                    reviewer=raw["reviewer"],
                    status=raw["status"],
                    source_dataset_versions=dict(raw["source_dataset_versions"]),
                    source_refs=dict(raw.get("source_refs", {})),
                )
            )
        except (KeyError, TypeError) as error:
            raise EvaluationError(f"Case {case_id or '<unknown>'} is incomplete") from error
    if not cases or len({item.case_id for item in cases}) != len(cases):
        raise EvaluationError("Evaluation suite needs unique, non-empty cases")
    return EvaluationSuite("1", str(payload.get("suite_id", "")), tuple(cases))


def _coverage(hits: int, denominator: int) -> float | None:
    return hits / denominator if denominator else None


def evaluate_case(
    case: EvaluationCase,
    mode: RetrievalMode,
    evidence: list[KnowledgeEvidence],
    expected_import_id: str,
    trace: RetrievalTrace | None = None,
) -> CaseResult:
    evidence_ids = tuple(item.logical_id for item in evidence)
    evidence_set = set(evidence_ids)
    seed_ids = tuple(
        item.logical_id
        for item in evidence
        if {"lexical", "vector"} & set(item.retrieval_sources)
    )
    top_five = set(seed_ids[:5])
    mandatory = set(case.mandatory_seed_ids)
    relevant_seeds = mandatory | set(case.acceptable_seed_ids)
    seed_hits = len(mandatory & top_five)
    reciprocal_rank = (
        next(
            (
                1.0 / rank
                for rank, item in enumerate(seed_ids, start=1)
                if item in relevant_seeds
            ),
            0.0,
        )
        if relevant_seeds
        else None
    )

    required_nodes = set(case.required_evidence_node_ids)
    node_hits = len(required_nodes & evidence_set)
    found_edges: set[tuple[str, str, str]] = set()
    missing_provenance: list[str] = []
    invalid_graph_records: list[str] = []
    node_provenance_complete = 0
    edge_provenance_complete = 0
    edge_provenance_total = 0
    for item in evidence:
        item_has_complete_provenance = True
        for field_name in ("import_id", "source_object_id", "source_version", "retrieval_sources"):
            if not getattr(item, field_name):
                missing_provenance.append(f"{item.logical_id}: {field_name}")
                item_has_complete_provenance = False
        if item_has_complete_provenance:
            node_provenance_complete += 1
        if not item.active:
            invalid_graph_records.append(f"{item.logical_id}: inactive")
        if item.revoked:
            invalid_graph_records.append(f"{item.logical_id}: revoked")
        if item.import_id and item.import_id != expected_import_id:
            invalid_graph_records.append(f"{item.logical_id}: wrong import {item.import_id}")
        expected_version = case.source_dataset_versions.get(item.dataset.value)
        if expected_version and item.source_version != expected_version:
            invalid_graph_records.append(
                f"{item.logical_id}: source version {item.source_version} != {expected_version}"
            )
        for context in item.relationship_context:
            edge_provenance_total += 1
            required_context_fields = [
                "relationship_type",
                "direction",
                "source_logical_id",
                "target_logical_id",
                "discovery_stage",
            ]
            if context.discovery_stage == "seed_expansion":
                required_context_fields.append("seed_logical_id")
            missing_edge_fields = [
                field_name
                for field_name in required_context_fields
                if not getattr(context, field_name)
            ]
            if missing_edge_fields:
                missing_provenance.append(
                    f"{item.logical_id}: relationship {context.relationship_type or '<unknown>'} "
                    f"missing {', '.join(missing_edge_fields)}"
                )
                continue
            edge_provenance_complete += 1
            found_edges.add(
                (
                    context.source_logical_id,
                    context.relationship_type,
                    context.target_logical_id,
                )
            )
            if (
                context.source_logical_id not in evidence_set
                or context.target_logical_id not in evidence_set
            ):
                invalid_graph_records.append(
                    f"{context.source_logical_id} --{context.relationship_type}--> "
                    f"{context.target_logical_id}: endpoint absent from evidence"
                )

    expected_edges = {
        (edge.source_id, edge.relationship_type, edge.target_id): edge.label
        for edge in case.required_edges
    }
    edge_hits = len(set(expected_edges) & found_edges)
    unsupported = tuple(
        expected_edges[edge] for edge in expected_edges if edge not in found_edges
    )
    labeled_relevant = mandatory | set(case.acceptable_seed_ids) | required_nodes
    excluded_hits = tuple(sorted(set(case.excluded_ids) & evidence_set))
    relevant_count = len(labeled_relevant & evidence_set)
    irrelevant_count = len(excluded_hits)
    adjudicated_count = relevant_count + irrelevant_count
    expansion_only_ids = tuple(
        item.logical_id
        for item in evidence
        if "neighbor" in item.retrieval_sources
        and not ({"lexical", "vector"} & set(item.retrieval_sources))
    )
    adjudicated_ids = labeled_relevant | set(case.excluded_ids)
    unadjudicated_expansion_ids = tuple(
        item for item in expansion_only_ids if item not in adjudicated_ids
    )
    review_complete = case.status in {"reviewed", "approved"}
    diagnostic_ids = labeled_relevant | set(case.excluded_ids)
    ranked_candidates = tuple(
        item
        for item in (trace.candidates if trace else ())
        if item.selected or item.logical_id in diagnostic_ids
    )

    return CaseResult(
        case_id=case.case_id,
        mode=mode.value,
        query=trace.query if trace else build_case_query(case),
        dataset_filters=trace.datasets if trace else case.dataset_filters,
        ranked_candidates=ranked_candidates,
        review_status=case.status,
        expected_no_mapping=case.expected_no_mapping,
        seed_ids=seed_ids,
        evidence_ids=evidence_ids,
        seed_recall_at_5=_coverage(seed_hits, len(mandatory)),
        seed_recall_hits=seed_hits,
        seed_recall_denominator=len(mandatory),
        reciprocal_rank=reciprocal_rank,
        required_node_coverage=_coverage(node_hits, len(required_nodes)),
        required_node_hits=node_hits,
        required_node_denominator=len(required_nodes),
        required_edge_coverage=_coverage(edge_hits, len(expected_edges)),
        required_edge_hits=edge_hits,
        required_edge_denominator=len(expected_edges),
        required_edge_labels=tuple(expected_edges.values()),
        missing_required_seed_ids=tuple(sorted(mandatory - top_five)),
        missing_required_node_ids=tuple(sorted(required_nodes - evidence_set)),
        unsupported_edges=unsupported,
        excluded_hits=excluded_hits,
        evidence_size=len(evidence),
        labeled_relevant_count=relevant_count,
        explicitly_irrelevant_count=irrelevant_count,
        unlabeled_count=len(evidence) - relevant_count - irrelevant_count,
        adjudicated_evidence_precision=_coverage(relevant_count, adjudicated_count),
        evidence_label_coverage=_coverage(adjudicated_count, len(evidence)),
        node_provenance_completeness=_coverage(
            node_provenance_complete, len(evidence)
        ),
        node_provenance_complete=node_provenance_complete,
        node_provenance_denominator=len(evidence),
        edge_provenance_completeness=_coverage(
            edge_provenance_complete, edge_provenance_total
        ),
        edge_provenance_complete=edge_provenance_complete,
        edge_provenance_denominator=edge_provenance_total,
        expansion_only_ids=expansion_only_ids,
        unadjudicated_expansion_ids=unadjudicated_expansion_ids,
        evidence_precision_conclusion_ready=(
            review_complete and not unadjudicated_expansion_ids
        ),
        missing_provenance=tuple(sorted(set(missing_provenance))),
        invalid_graph_records=tuple(sorted(set(invalid_graph_records))),
    )


def _macro(values: list[float | None]) -> tuple[int, float | None]:
    present = [item for item in values if item is not None]
    return len(present), fmean(present) if present else None


def _aggregate(mode: RetrievalMode, cases: list[CaseResult]) -> ModeAggregate:
    recall_n, recall = _macro([item.seed_recall_at_5 for item in cases])
    mrr_n, mrr = _macro([item.reciprocal_rank for item in cases])
    node_n, node = _macro([item.required_node_coverage for item in cases])
    edge_n, edge = _macro([item.required_edge_coverage for item in cases])
    precision_n, precision = _macro(
        [item.adjudicated_evidence_precision for item in cases]
    )
    label_n, label = _macro([item.evidence_label_coverage for item in cases])
    node_provenance_n, node_provenance = _macro(
        [item.node_provenance_completeness for item in cases]
    )
    edge_provenance_n, edge_provenance = _macro(
        [item.edge_provenance_completeness for item in cases]
    )
    return ModeAggregate(
        mode.value,
        len(cases),
        recall_n,
        recall,
        mrr_n,
        mrr,
        node_n,
        node,
        edge_n,
        edge,
        precision_n,
        precision,
        label_n,
        label,
        node_provenance_n,
        node_provenance,
        edge_provenance_n,
        edge_provenance,
        sum(item.evidence_size for item in cases),
        sum(item.labeled_relevant_count for item in cases),
        sum(item.explicitly_irrelevant_count for item in cases),
        sum(item.unlabeled_count for item in cases),
    )


def run_evaluation_suite(
    suite: EvaluationSuite,
    retrieve: Callable[
        [EvaluationCase, RetrievalMode], list[KnowledgeEvidence] | RetrievalResult
    ],
    settings: dict[str, Any],
) -> EvaluationResult:
    import_id = str(settings.get("import_id", ""))
    if not import_id:
        raise EvaluationError("Evaluation requires a fixed import_id")
    collected = []
    for case in suite.cases:
        for mode in RetrievalMode:
            retrieved = retrieve(case, mode)
            if isinstance(retrieved, RetrievalResult):
                collected.append(
                    evaluate_case(
                        case,
                        mode,
                        list(retrieved.evidence),
                        import_id,
                        retrieved.trace,
                    )
                )
            else:
                collected.append(evaluate_case(case, mode, retrieved, import_id))
    results = tuple(collected)
    aggregates = tuple(
        _aggregate(mode, [item for item in results if item.mode == mode.value])
        for mode in RetrievalMode
    )
    return EvaluationResult("1", suite.suite_id, dict(settings), results, aggregates)


def render_markdown_report(result: EvaluationResult) -> str:
    def metric(value: float | None, count: int) -> str:
        return f"{value:.3f} ({count} cases)" if value is not None else "N/A (0 cases)"

    lines = [
        f"# GraphRAG retrieval evaluation: {result.suite_id}",
        "",
        "This report keeps metric denominators visible and is not a single quality score.",
        "Expansion is evaluated for evidence and edge coverage; it does not increase Seed Recall@5.",
        "Unlabeled records are reported separately and are not assumed to be wrong.",
        "Evidence-precision conclusions require an independently reviewed case and adjudication of every expansion-only record.",
        "",
        "## Reproduction settings",
        "",
        "```json",
        json.dumps(result.settings, indent=2, sort_keys=True),
        "```",
        "",
        "## Mode comparison",
        "",
        "| Mode | Seed Recall@5 | MRR | Node coverage | Edge coverage | Evidence (relevant / excluded / unlabeled) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in result.aggregates:
        lines.append(
            f"| {item.mode} | {metric(item.macro_seed_recall_at_5, item.seed_recall_case_count)} "
            f"| {metric(item.macro_mrr, item.mrr_case_count)} "
            f"| {metric(item.macro_required_node_coverage, item.node_coverage_case_count)} "
            f"| {metric(item.macro_required_edge_coverage, item.edge_coverage_case_count)} "
            f"| {item.total_evidence_records} ({item.total_labeled_relevant} / "
            f"{item.total_explicitly_irrelevant} / {item.total_unlabeled}) |"
        )
    lines.extend(
        [
            "",
            "## Precision and provenance",
            "",
            "Precision is calculated only over explicitly adjudicated records. Label coverage shows how much of the evidence bundle was adjudicated.",
            "",
            "| Mode | Adjudicated precision | Label coverage | Node provenance | Edge provenance |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for item in result.aggregates:
        lines.append(
            f"| {item.mode} "
            f"| {metric(item.macro_adjudicated_evidence_precision, item.precision_case_count)} "
            f"| {metric(item.macro_evidence_label_coverage, item.label_coverage_case_count)} "
            f"| {metric(item.macro_node_provenance_completeness, item.node_provenance_case_count)} "
            f"| {metric(item.macro_edge_provenance_completeness, item.edge_provenance_case_count)} |"
        )
    lines.extend(["", "## Per-case diagnostics", ""])
    for item in result.cases:
        def rank(value: int | None) -> str:
            return str(value) if value is not None else "—"

        def score(value: float | None) -> str:
            return f"{value:.6f}" if value is not None else "—"

        lines.extend(
            [
                f"### {item.case_id} — {item.mode}",
                "",
                f"- Review status: `{item.review_status}`",
                f"- Dataset filters: {', '.join(item.dataset_filters)}",
                "- Query:",
                "",
                "```text",
                item.query,
                "```",
                "",
                "| Candidate | Lexical rank | Lexical score | Vector rank | Vector score | Fused rank | Fused score | Selected seed |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for candidate in item.ranked_candidates:
            lines.append(
                f"| {candidate.logical_id} | {rank(candidate.lexical_rank)} "
                f"| {score(candidate.lexical_score)} | {rank(candidate.vector_rank)} "
                f"| {score(candidate.vector_score)} | {candidate.fused_rank} "
                f"| {candidate.fused_score:.6f} | {'yes' if candidate.selected else 'no'} |"
            )
        if not item.ranked_candidates:
            lines.append("| _No trace captured_ | — | — | — | — | — | — | — |")
        lines.extend(
            [
                "",
                f"- Seed Recall@5: {item.seed_recall_hits}/{item.seed_recall_denominator}",
                f"- Required nodes: {item.required_node_hits}/{item.required_node_denominator}",
                f"- Required edges: {item.required_edge_hits}/{item.required_edge_denominator}",
                f"- Adjudicated evidence precision: {item.labeled_relevant_count}/{item.labeled_relevant_count + item.explicitly_irrelevant_count}",
                f"- Evidence label coverage: {item.labeled_relevant_count + item.explicitly_irrelevant_count}/{item.evidence_size}",
                f"- Node provenance: {item.node_provenance_complete}/{item.node_provenance_denominator}",
                f"- Edge provenance: {item.edge_provenance_complete}/{item.edge_provenance_denominator}",
                f"- Expansion-only IDs: {', '.join(item.expansion_only_ids) or 'none'}",
                f"- Unadjudicated expansion-only IDs: {', '.join(item.unadjudicated_expansion_ids) or 'none'}",
                f"- Evidence-precision conclusion ready: {'yes' if item.evidence_precision_conclusion_ready else 'no'}",
                f"- Missing seeds: {', '.join(item.missing_required_seed_ids) or 'none'}",
                f"- Missing nodes: {', '.join(item.missing_required_node_ids) or 'none'}",
                f"- Unsupported edges: {', '.join(item.unsupported_edges) or 'none'}",
                f"- Excluded hits: {', '.join(item.excluded_hits) or 'none'}",
                f"- Missing provenance: {', '.join(item.missing_provenance) or 'none'}",
                f"- Invalid graph records: {', '.join(item.invalid_graph_records) or 'none'}",
                "",
            ]
        )
        graph_edges = result.settings.get("required_edge_graph_presence", {})
        if item.required_edge_labels:
            insertion = [
                f"- Gold edge in active import: {label} = "
                f"{'present' if graph_edges.get(label) is True else 'missing' if graph_edges.get(label) is False else 'not checked'}"
                for label in item.required_edge_labels
            ]
            lines[-1:-1] = insertion
    lines.extend(
        [
            "## Boundary",
            "",
            "Threat-generation precision, mapping accuracy, invalid model-selected IDs, and reviewer-rated scenario faithfulness remain unscored until Checkpoint D supplies mapping outputs.",
        ]
    )
    return "\n".join(lines) + "\n"


def write_evaluation_outputs(
    result: EvaluationResult, json_path: Path, markdown_path: Path
) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(render_markdown_report(result), encoding="utf-8")
