from copy import deepcopy
from dataclasses import replace

import pytest

from app.knowledge.mapping import MappingFramework
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import GraphSearchRecord
from app.knowledge.retrieval import RetrievalMode, SearchSeedType
from app.providers.base import EmbeddingResult, ProviderError
from app.threats import (
    ThreatGenerationService,
    ThreatOperationalError,
    ThreatPublicationError,
    ThreatValidationError,
    derive_dfd_targets,
    missing_explicit_definition_conditions,
    prefer_specific_technique_ids,
    mapping_decision_schema,
    inspect_mapping_verdicts,
    related_target_batches,
)


def test_parent_technique_is_removed_when_specific_child_is_selected():
    assert prefer_specific_technique_ids(["T1499", "T1499.002", "T1499.003"]) == [
        "T1499.002", "T1499.003",
    ]
    assert prefer_specific_technique_ids(["T1565"]) == ["T1565"]


def test_keyed_mapping_schema_requires_every_offered_id():
    schema = mapping_decision_schema(["T1001", "T1002"])
    judgments = schema["properties"]["judgments"]
    assert judgments["type"] == "object"
    assert judgments["required"] == ["T1001", "T1002"]
    assert set(judgments["properties"]) == {"T1001", "T1002"}


def test_missing_enumeration_target_is_repaired_from_allowed_ids():
    dfd = approved_dfd()
    fixture = outputs()
    valid = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    del fixture["threat_enumerate"][0]["candidates"][0]["target_id"]
    fixture["threat_enumerate_repair"] = [{"candidate": valid}]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd)
    result = generated.generate(project(), dfd)
    assert result["excluded_count"] == 0
    assert result["threats"][0]["target_id"] == "process-1"
    assert len(generated.enumeration_attempts) == 1
    repair_request = next(r for r in provider.requests if r.task == "threat_enumerate_repair")
    assert "process-1" in repair_request.response_schema["properties"]["candidate"]["properties"]["target_id"]["enum"]


def test_failed_enumeration_repair_is_excluded_and_counted():
    dfd = approved_dfd()
    fixture = outputs()
    valid = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    invalid = deepcopy(valid)
    del invalid["target_id"]
    fixture["threat_enumerate"][0]["candidates"] = [valid, invalid]
    fixture["threat_enumerate_repair"] = [{"candidate": invalid}, {"candidate": invalid}]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, max_enumeration_repairs=1, max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert result["excluded_count"] == 1
    assert generated.excluded_candidates[0]["status"] == "enumeration_incomplete"
    assert "target_id" in generated.excluded_candidates[0]["reason"]
    assert generated.enumeration_exclusion_rate == 0.5
    assert generated.mapping_exclusion_rate == 0


def test_truncated_enumeration_is_not_repaired_as_missing_field():
    from app.providers.base import ProviderResult
    dfd = approved_dfd()
    fixture = outputs()
    invalid = deepcopy(fixture["threat_enumerate"][0])
    del invalid["candidates"][0]["target_id"]
    truncated = ProviderResult(
        success=True, parsed_output=invalid, provider="openrouter", model="deepseek/deepseek-v4.1-flash",
        latency_ms=1, usage={"completion_tokens": 32768}, finish_reason="length",
    )
    # One call over all four targets, then halves, then a single target that cannot split.
    fixture["threat_enumerate"] = [truncated] * 3
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([]), dfd, enumeration_max_output_tokens=32768)
    with pytest.raises(ThreatValidationError, match="truncated"):
        generated.generate(project(), dfd)
    assert [len(r.response_schema["properties"]["candidates"]["items"]["properties"]["target_id"]["enum"])
            for r in provider.requests] == [4, 2, 1]
    assert not any(r.task == "threat_enumerate_repair" for r in provider.requests)
    assert generated.enumeration_attempts[0]["finish_reason"] == "length"


def test_related_target_batch_keeps_flow_with_endpoints():
    dfd = approved_dfd()
    flow = dfd["data_flows"][0]
    related = {flow["id"], flow["source_node_id"], flow["target_node_id"]}
    batches = related_target_batches(dfd, set(derive_dfd_targets(dfd)), 4)
    assert any(related <= set(batch) for batch in batches)


def test_system_enumeration_is_one_call_with_a_candidate_ceiling():
    dfd = approved_dfd()
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", outputs())
    service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd,
            max_candidates=5).generate(project(), dfd)
    requests = [r for r in provider.requests if r.task == "threat_enumerate"]
    assert len(requests) == 1
    schema = requests[0].response_schema["properties"]["candidates"]
    assert set(schema["items"]["properties"]["target_id"]["enum"]) == set(derive_dfd_targets(dfd))
    assert schema["maxItems"] == 5
    prompt = requests[0].prompt
    assert "Return at most 5 candidates" in prompt
    assert "ceiling, not a target" in prompt
    assert "Work through the components" in prompt
    assert "can warrant several threats" in prompt
    assert "only when it concerns data in transit or the crossing itself" in prompt
    assert "Do not write one threat per target" in prompt
    assert "defeat the system's stated security purpose" in prompt
    assert "attack_behavior" in schema["items"]["required"]


def test_candidates_over_ceiling_are_dropped_before_mapping_and_recorded():
    dfd = approved_dfd()
    fixture = outputs()
    original = fixture["threat_enumerate"][0]["candidates"][0]
    fixture["threat_enumerate"][0]["candidates"] = [deepcopy(original)] + [
        {**deepcopy(original), "title": f"Request manipulation {index}",
         "scenario": f"An attacker changes a request before processing {index}."}
        for index in (1, 2)
    ]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, max_candidates=1)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert result["threats"][0]["title"] == "Request manipulation"
    assert [r.task for r in provider.requests].count("technique_map") == 1
    assert [item["title"] for item in generated.over_budget_candidates] == [
        "Request manipulation 1", "Request manipulation 2",
    ]
    assert all(item["status"] == "over_candidate_budget" for item in generated.over_budget_candidates)
    assert result["excluded_count"] == 0


def test_truncation_splits_batch_and_uses_only_valid_subresponses():
    from app.providers.base import ProviderResult
    dfd = approved_dfd()
    fixture = outputs()
    candidate = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    fixture["threat_enumerate"] = [
        ProviderResult(success=True, parsed_output={}, provider="openrouter", model="deepseek/deepseek-v4.1-flash",
                       latency_ms=1, usage={"completion_tokens": 32768}, finish_reason="length"),
        {"candidates": [candidate]}, {"candidates": []},
    ]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, max_candidates=5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    requests = [request for request in provider.requests if request.task == "threat_enumerate"]
    assert len(requests) == 3
    # Each half receives half the ceiling, rounded up.
    assert [r.response_schema["properties"]["candidates"]["maxItems"] for r in requests] == [5, 3, 3]
    assert not any(request.task == "threat_enumerate_repair" for request in provider.requests)


def test_query_embeddings_are_batched_into_one_call():
    dfd = approved_dfd()
    fixture = two_candidate_mapping_fixture({})
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    embed_calls = []
    original_embed = provider.embed
    provider.embed = lambda texts, task_type: (embed_calls.append(list(texts)), original_embed(texts, task_type))[1]
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    first_review = fixture["mitigate_and_review"][0]["reviews"]["candidate-1"]
    provider.outputs["mitigate_and_review"].append({"reviews": {"candidate-2": {
        **deepcopy(first_review), "scenario": "An attacker changes a request before processing twice."}}})
    assert len(service(provider, graph, dfd).generate(project(), dfd)["threats"]) == 2
    assert len(embed_calls) == 1
    # Two candidates, each with a behavior, a scenario, and a threat-context query; the two
    # candidates share one behavior text, which is embedded once.
    assert len(embed_calls[0]) == 5


def test_empty_mapping_response_retries_next_provider_and_records_both_attempts():
    from app.providers.base import ProviderResult
    dfd = approved_dfd()
    fixture = outputs()
    good = fixture["technique_map"][0]
    fixture["technique_map"] = [
        ProviderResult(success=False, parsed_output=None, provider="openrouter", model="deepseek/deepseek-v4.1-flash",
                       latency_ms=1, error_code="empty_response", error_message="OpenRouter returned no text",
                       retryable=True, served_by="DeepSeek", usage={"completion_tokens": 50},
                       reasoning_tokens=50, raw_response_body={"choices": [{"message": {"content": ""}}]}),
        good,
    ]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    provider.provider_order = ("DeepSeek", "DeepInfra")
    recorded = []
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, run_recorder=lambda **values: recorded.append(values))
    assert generated.generate(project(), dfd)["threats"]
    requests = [request for request in provider.requests if request.task == "technique_map"]
    assert requests[1].provider_order == ("DeepInfra",)
    mapping_run = next(run for run in recorded if run["task"] == "technique_map")
    assert mapping_run["call_details"][0]["error_code"] == "empty_response"
    assert mapping_run["call_details"][0]["raw_response_body"]


def test_failed_provider_attempt_is_checkpointed_before_retry(tmp_path):
    from app.generation_checkpoint import GenerationCheckpoint
    from app.providers.base import ProviderResult

    dfd = approved_dfd()
    fixture = outputs()
    fixture["technique_map"] = [ProviderResult(
        success=False, parsed_output=None, provider="openrouter", model="deepseek/deepseek-v4.1-flash",
        latency_ms=1, error_code="empty_response", error_message="OpenRouter returned no text",
        retryable=True, served_by="DeepInfra", raw_response_body={"id": "raw-attempt"},
    )] * 2
    checkpoint = GenerationCheckpoint(tmp_path / "run.json", {"model": "deepseek/deepseek-v4.1-flash"})
    generated = service(FakeProvider("deepseek/deepseek-v4.1-flash", fixture),
                        FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, checkpoint=checkpoint)
    with pytest.raises(ThreatOperationalError):
        generated.generate(project(), dfd)
    assert [attempt["raw_response_body"]["id"] for attempt in checkpoint.data["provider_attempts"]] == [
        "raw-attempt", "raw-attempt",
    ]


def test_reasoning_budget_exhaustion_excludes_candidate_below_gate():
    from app.providers.base import ProviderResult
    dfd = approved_dfd()
    fixture = outputs()
    first = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    second = deepcopy(first)
    second["scenario"] = "An attacker changes a request before processing twice."
    fixture["threat_enumerate"][0]["candidates"] = [first, second]
    exhausted = ProviderResult(success=False, parsed_output=None, provider="openrouter",
                               model="deepseek/deepseek-v4.1-flash", latency_ms=1,
                               error_code="empty_response", error_message="OpenRouter returned no text",
                               retryable=True, finish_reason="length", usage={"completion_tokens": 8192},
                               reasoning_tokens=8192)
    fixture["technique_map"] = [exhausted, exhausted, {
        "mappings": {"candidate-2": deepcopy(fixture["technique_map"][0]["mappings"]["candidate-1"])}
    }]
    fixture["mitigate_and_review"] = [{
        "reviews": {"candidate-2": deepcopy(fixture["mitigate_and_review"][0]["reviews"]["candidate-1"])}
    }]
    fixture["mitigate_and_review"][0]["reviews"]["candidate-2"]["scenario"] = second["scenario"]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert generated.excluded_candidates[0]["reason"] == "reasoning_budget_exhausted"
    mapping_requests = [request for request in provider.requests if request.task == "technique_map"]
    assert mapping_requests[1].reasoning_effort == "low"
    assert mapping_requests[1].max_output_tokens == 32768


def test_reasoning_budget_exhaustion_obeys_combined_gate_and_consecutive_limit():
    from app.providers.base import ProviderResult

    dfd = approved_dfd()
    exhausted = ProviderResult(success=False, parsed_output=None, provider="openrouter",
                               model="deepseek/deepseek-v4.1-flash", latency_ms=1,
                               error_code="empty_response", error_message="OpenRouter returned no text",
                               retryable=True, finish_reason="length", usage={"completion_tokens": 8192})
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    one = outputs()
    one["technique_map"] = [exhausted, exhausted]
    with pytest.raises(ThreatValidationError, match="excluded 1 of 1"):
        service(FakeProvider("deepseek/deepseek-v4.1-flash", one), graph, dfd).generate(project(), dfd)

    many = outputs()
    original = many["threat_enumerate"][0]["candidates"][0]
    many["threat_enumerate"][0]["candidates"] = [
        {**deepcopy(original), "scenario": f"An attacker changes a request before processing {index}."}
        for index in range(4)
    ]
    many["technique_map"] = [exhausted] * 6
    with pytest.raises(ThreatValidationError, match="3 consecutive candidates"):
        service(FakeProvider("deepseek/deepseek-v4.1-flash", many), graph, dfd,
                max_excluded_fraction=1.0).generate(project(), dfd)


def test_unsupported_adaptive_cap_excludes_candidate_instead_of_failing_run():
    from app.providers.base import ProviderResult

    dfd = approved_dfd()
    fixture = outputs()
    first = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    second = {**deepcopy(first), "scenario": "An attacker changes a request before processing twice."}
    fixture["threat_enumerate"][0]["candidates"] = [first, second]
    fixture["technique_map"] = [
        ProviderResult(success=False, parsed_output=None, provider="openrouter",
                       model="deepseek/deepseek-v4.1-flash", latency_ms=1,
                       error_code="empty_response", retryable=True, finish_reason="length"),
        ProviderResult(success=False, parsed_output=None, provider="openrouter",
                       model="deepseek/deepseek-v4.1-flash", latency_ms=1,
                       error_code="provider_request_failed", retryable=False,
                       error_message="HTTP 400 max_tokens unsupported"),
        {"mappings": {"candidate-2": deepcopy(fixture["technique_map"][0]["mappings"]["candidate-1"])}},
    ]
    fixture["mitigate_and_review"] = [{"reviews": {
        "candidate-2": deepcopy(fixture["mitigate_and_review"][0]["reviews"]["candidate-1"])
    }}]
    fixture["mitigate_and_review"][0]["reviews"]["candidate-2"]["scenario"] = second["scenario"]
    generated = service(FakeProvider("deepseek/deepseek-v4.1-flash", fixture),
                        FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, max_excluded_fraction=0.5)
    assert len(generated.generate(project(), dfd)["threats"]) == 1
    assert generated.excluded_candidates[0]["reason"] == "reasoning_budget_exhausted"


def test_run_cost_ceiling_blocks_call_before_provider_is_charged():
    class CostProvider(FakeProvider):
        def _estimated_max_cost(self, request):
            return 2.0

    dfd = approved_dfd()
    provider = CostProvider("deepseek/deepseek-v4.1-flash", outputs())
    generated = service(provider, FakeGraph([]), dfd, max_run_cost_usd=1.0)
    with pytest.raises(ThreatOperationalError, match="cost ceiling"):
        generated.generate(project(), dfd)
    assert provider.requests == []


def test_actual_attempt_cost_is_reported_in_stage_and_run():
    from app.providers.base import ProviderResult

    dfd = approved_dfd()
    fixture = outputs()
    fixture["threat_enumerate"] = [ProviderResult(
        success=True, parsed_output=fixture["threat_enumerate"][0], provider="openrouter",
        model="deepseek/deepseek-v4.1-flash", latency_ms=1,
        usage={"prompt_tokens": 100, "completion_tokens": 100}, cost_usd=0.004,
    )]
    runs = []
    generated = service(FakeProvider("deepseek/deepseek-v4.1-flash", fixture),
                        FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, run_recorder=lambda **values: runs.append(values))
    assert generated.generate(project(), dfd)["threats"]
    assert generated.run_cost_usd == 0.004
    assert runs[0]["call_details"][0]["cost_usd"] == 0.004
    assert not runs[0]["call_details"][0]["cost_estimated"]


def test_actual_cost_over_ceiling_stops_before_next_call():
    from app.providers.base import ProviderResult

    dfd = approved_dfd()
    fixture = outputs()
    fixture["threat_enumerate"] = [ProviderResult(
        success=True, parsed_output=fixture["threat_enumerate"][0], provider="openrouter",
        model="deepseek/deepseek-v4.1-flash", latency_ms=1,
        usage={"completion_tokens": 1}, cost_usd=2.0,
    )]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, FakeGraph([]), dfd, max_run_cost_usd=1.0)
    with pytest.raises(ThreatOperationalError, match="cost ceiling"):
        generated.generate(project(), dfd)
    assert [request.task for request in provider.requests] == ["threat_enumerate"]


def test_mapping_inspection_names_missing_and_duplicate_ids():
    first = {"technique_id": "T1001", "fit": "no", "scenario_quote": "", "technique_quote": "",
             "prerequisite": "not established", "prerequisite_quote": "", "reason": "No match"}
    result = inspect_mapping_verdicts([first, first], ["T1001", "T1002"])
    assert result.missing_ids == ("T1002",)
    assert result.duplicate_ids == ("T1001",)
    assert result.valid == {}


def test_parent_child_mapping_publishes_only_specific_child():
    dfd = approved_dfd()
    graph = FakeGraph([
        record(Dataset.ATTACK, "T1499", RecordType.TECHNIQUE),
        record(Dataset.ATTACK, "T1499.002", RecordType.TECHNIQUE),
    ])
    fixture = outputs(mapping_id="T1499", evidence_id="attack:T1499")
    judgments = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"]
    judgments.append({"technique_id": "T1499.002", "fit": "yes", "scenario_quote": "changes a request",
                      "technique_quote": "Description for T1499.002", "prerequisite": "none required", "prerequisite_quote": "",
                      "reason": "More specific behavior."})
    provider = FakeProvider("openai/gpt-5.4", fixture)
    result = service(provider, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1499.002"]
    prompt = next(request.prompt for request in provider.requests if request.task == "technique_map")
    assert "Prefer the most specific fitting technique" not in prompt


def test_new_mapping_prompt_keeps_parent_when_only_parent_is_yes():
    dfd = approved_dfd()
    graph = FakeGraph([
        record(Dataset.ATTACK, "T1499", RecordType.TECHNIQUE),
        record(Dataset.ATTACK, "T1499.002", RecordType.TECHNIQUE),
    ])
    fixture = outputs(mapping_id="T1499", evidence_id="attack:T1499")
    fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"].append({
        "technique_id": "T1499.002", "fit": "no", "scenario_quote": "", "technique_quote": "",
        "prerequisite": "not established", "prerequisite_quote": "", "reason": "Child behavior is absent.",
    })
    result = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1499"]


class FakeProvider:
    name = "openrouter"

    def __init__(self, model, outputs):
        self.model = model
        self.outputs = {key: list(value) for key, value in outputs.items()}
        self.requests = []

    def generate_structured(self, request):
        self.requests.append(request)
        output = self.outputs[request.task].pop(0)
        if isinstance(output, Exception):
            raise output
        return deepcopy(output)

    def embed(self, texts, task_type):
        return EmbeddingResult(
            vectors=[[0.0] * 1536 for _ in texts],
            provider="openrouter",
            model="openai/text-embedding-3-small",
            dimensions=1536,
        )


class FakeGraph:
    def __init__(self, records):
        self.records = list(records)

    def lexical_search(self, query, datasets, limit):
        return [record for record in self.records if record.dataset in datasets][:limit]

    def vector_search(self, vector, datasets, limit):
        return []

    def expand_one_hop(self, seed_logical_ids, relationship_types, limit, query_vector=None):
        return []

    def relationships_within(self, logical_ids, relationship_types, limit):
        return []

    def resolve_mapping_target(self, framework, external_id):
        dataset = Dataset.ATTACK if framework is MappingFramework.MITRE_ATTACK else Dataset.ATLAS
        return next(
            (
                record
                for record in self.records
                if record.dataset is dataset and record.external_id == external_id
            ),
            None,
        )


def record(dataset, external_id, record_type):
    return GraphSearchRecord(
        logical_id=f"{dataset.value}:{external_id}",
        dataset=dataset,
        external_id=external_id,
        name=f"Knowledge {external_id}",
        description=f"Description for {external_id}",
        record_type=record_type,
        active=True,
        revoked=False,
        source_version="test",
        score=1.0,
    )


def approved_dfd(*, ai=False):
    return {
        "schema_version": "0.2.0",
        "project_id": "project-1",
        "dfd_id": "dfd-1",
        "dfd_version": 2,
        "status": "approved",
        "approved_at": "2026-11-30T10:00:00+00:00",
        "title": "Assistant",
        "system_types": ["ai"] if ai else ["web"],
        "source_documents": [],
        "nodes": [
            {
                "id": "process-1",
                "kind": "process",
                "name": "Inference API",
                "description": "Processes requests",
                "is_ai_component": ai,
                "provenance": {
                    "origin": "user_added",
                    "rationale": "",
                    "evidence": [],
                    "confidence": "not_applicable",
                },
            },
            {
                "id": "client-1",
                "kind": "external_entity",
                "name": "Client",
                "description": "Calls the API",
                "is_ai_component": False,
                "provenance": {
                    "origin": "user_added",
                    "rationale": "",
                    "evidence": [],
                    "confidence": "not_applicable",
                },
            },
        ],
        "data_flows": [
            {
                "id": "flow-1",
                "name": "Request",
                "description": "Client request",
                "source_node_id": "client-1",
                "target_node_id": "process-1",
                "data_items": ["request"],
                "protocol": "HTTPS",
                "provenance": {
                    "origin": "user_added",
                    "rationale": "",
                    "evidence": [],
                    "confidence": "not_applicable",
                },
            }
        ],
        "trust_boundaries": [
            {
                "id": "boundary-1",
                "name": "Service boundary",
                "description": "Boundary",
                "member_node_ids": ["process-1"],
                "provenance": {
                    "origin": "user_added",
                    "rationale": "",
                    "evidence": [],
                    "confidence": "not_applicable",
                },
            }
        ],
        "assumptions": [],
    }


def project(*, ai=False):
    return {
        "id": "project-1",
        "frameworks": ["stride", "mitre_attack"] + (["mitre_atlas"] if ai else []),
    }


def outputs(*, mapping_id=None, ai=False, evidence_id="capec:CAPEC-100"):
    decisions = {
        "mitre_attack": {
            "attacker_action": "changes a request before processing",
            "judgments": ([{"technique_id": mapping_id, "fit": "yes", "scenario_quote": "changes a request", "technique_quote": "Description for " + mapping_id, "prerequisite": "none required", "prerequisite_quote": "", "reason": "The action matches."}] if mapping_id else []),
        }
    }
    if ai:
        decisions["mitre_atlas"] = {
                "attacker_action": "changes a request before processing",
                "judgments": [],
            }
    return {
        "threat_enumerate": [
            {
                "candidates": [
                    {
                        "candidate_id": "candidate-1",
                        "target_id": "process-1",
                        "target_type": "process",
                        "stride_category": "tampering",
                        "title": "Request manipulation",
                        "scenario": "An attacker changes a request before processing.",
                        "impact": "Untrusted operations are performed.",
                        "rationale": "The process accepts external input.",
                        "attack_behavior": "alter a request in transit before the server processes it",
                    }
                ]
            }
        ],
        "technique_map": [{"mappings": {"candidate-1": decisions}}],
        "mitigate_and_review": [
            {
                "reviews": {
                    "candidate-1": {
                        "decision": "keep",
                        "title": "Request manipulation",
                        "scenario": "An attacker changes a request before processing.",
                        "impact": "Untrusted operations are performed.",
                        "rationale": "The process accepts external input.",
                        "mitigations": ["Authenticate requests and validate integrity."],
                        "likelihood": 3,
                        "risk_impact": 4,
                        "score": 12,
                        "risk_rationale": "External input can affect a sensitive process.",
                        "evidence_ids": [evidence_id],
                    }
                }
            }
        ],
    }


def service(primary, graph, dfd, fallback=None, reload_dfd=None, **options):
    return ThreatGenerationService(
        primary_provider=primary,
        fallback_provider=fallback,
        graph=graph,
        reload_dfd=reload_dfd or (lambda: {"dfd": deepcopy(dfd)}),
        retry_delay_seconds=0,
        **options,
    )


def test_generation_keeps_evaluation_trace_outside_published_schema():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1499", RecordType.TECHNIQUE)])
    generated = service(FakeProvider("openai/gpt-5.4", outputs(mapping_id="T1499", evidence_id="attack:T1499")), graph, dfd)
    result = generated.generate(project(), dfd)
    trace = generated.evaluation_traces[0]
    assert "evaluation_traces" not in result
    assert trace["threat_id"] == result["threats"][0]["threat_id"]
    assert "T1499" in trace["retrieved_shortlist"]["mitre_attack"]
    assert trace["candidate_judgments"]["mitre_attack"][0]["fit"] == "yes"
    assert trace["raw_proposed_ids"]["mitre_attack"] == ["T1499"]
    assert trace["final_ids"]["mitre_attack"] == ["T1499"]


def test_rejected_raw_mapping_id_is_available_in_evaluation_trace():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1499", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T9999", evidence_id="attack:T1499")
    fixture["technique_map"].append(deepcopy(fixture["technique_map"][0]))
    generated = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd)
    with pytest.raises(ThreatValidationError):
        generated.generate(project(), dfd)
    assert generated.evaluation_traces[0]["raw_proposed_ids"]["mitre_attack"] == ["T9999"]


def test_ai_target_derivation_covers_nodes_flows_and_boundaries():
    targets = derive_dfd_targets(approved_dfd(ai=True))
    assert targets["process-1"].is_ai_target is True
    assert targets["flow-1"].is_ai_target is True
    assert targets["boundary-1"].is_ai_target is True
    assert targets["client-1"].is_ai_target is False


def test_attack_shortlist_fuses_behavior_and_scenario_queries(monkeypatch):
    dfd = approved_dfd()
    candidate = outputs()["threat_enumerate"][0]["candidates"][0]
    behavior = [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE) for number in range(1001, 1011)]
    scenario = [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE) for number in (1001, *range(2001, 2010))]
    context = record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)
    calls = []

    def fake_retrieve(request, provider, graph, settings, *, mode):
        calls.append((request.query, request.seed_type, mode))
        if request.seed_type is SearchSeedType.ATTACK_TECHNIQUE:
            return behavior if request.query == candidate["attack_behavior"] else scenario
        return [context, *behavior]

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    generated = service(FakeProvider("openai/gpt-5.4-mini", outputs()), FakeGraph([]), dfd)
    evidence = generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])

    assert calls[0] == (candidate["attack_behavior"], SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.VECTOR_EXPANDED)
    assert calls[1] == (candidate["scenario"], SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.VECTOR_EXPANDED)
    assert calls[2][1:] == (SearchSeedType.THREAT_CONTEXT, RetrievalMode.HYBRID_EXPANDED)
    attack = [item.external_id for item in evidence if item.dataset is Dataset.ATTACK]
    # Reciprocal-rank fusion: the technique both queries found leads, then the lists alternate
    # rank by rank with the behavior query first on ties, capped at twelve.
    assert attack == ["T1001", "T1002", "T2001", "T1003", "T2002", "T1004", "T2003",
                      "T1005", "T2004", "T1006", "T2005", "T1007"]
    assert context in evidence


def test_candidate_without_behavior_uses_scenario_query_alone(monkeypatch):
    dfd = approved_dfd()
    candidate = deepcopy(outputs()["threat_enumerate"][0]["candidates"][0])
    del candidate["attack_behavior"]
    calls = []

    def fake_retrieve(request, provider, graph, settings, *, mode):
        calls.append((request.query, request.seed_type, mode))
        return [record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    service(FakeProvider("m", outputs()), FakeGraph([]), dfd)._retrieve_candidate_evidence(
        None, candidate, derive_dfd_targets(dfd)["process-1"])
    assert calls[0] == (candidate["scenario"], SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.VECTOR_EXPANDED)
    assert all(call[0] != "" for call in calls)


def test_denial_of_service_adds_a_capped_lexical_hint(monkeypatch):
    dfd = approved_dfd()
    candidate = deepcopy(outputs()["threat_enumerate"][0]["candidates"][0])
    candidate["stride_category"] = "denial_of_service"
    vector = [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE) for number in range(1001, 1013)]
    hint = [replace(record(Dataset.ATTACK, external_id, RecordType.TECHNIQUE), name=name) for external_id, name in (
        ("T1498", "Network Denial of Service"), ("T1499", "Endpoint Denial of Service"),
        ("T1499.002", "Service Exhaustion Flood"), ("T1499.003", "Application Exhaustion Flood"),
        ("T1584.005", "Botnet"), ("T1543.002", "Systemd Service"))]
    calls = []

    def fake_retrieve(request, provider, graph, settings, *, mode):
        calls.append((request.query, request.seed_type, mode))
        if mode is RetrievalMode.LEXICAL:
            return hint
        return vector if request.seed_type is SearchSeedType.ATTACK_TECHNIQUE else []

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    generated = service(FakeProvider("m", outputs()), FakeGraph([]), dfd)
    evidence = generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])
    assert ("denial of service", SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.LEXICAL) in calls
    attack = [item.external_id for item in evidence if item.dataset is Dataset.ATTACK]
    assert len(attack) == 12
    assert "T1498" in attack and "T1499" in attack
    # Only the first four lexical results may enter the fusion.
    assert "T1584.005" not in attack and "T1543.002" not in attack

    calls.clear()
    candidate["stride_category"] = "tampering"
    generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])
    assert all(mode is not RetrievalMode.LEXICAL for _, _, mode in calls)


def test_attack_behavior_is_not_sent_to_mapping_or_published():
    dfd = approved_dfd()
    provider = FakeProvider("m", outputs(mapping_id="T1499", evidence_id="attack:T1499"))
    graph = FakeGraph([record(Dataset.ATTACK, "T1499", RecordType.TECHNIQUE)])
    result = service(provider, graph, dfd).generate(project(), dfd)
    mapping_prompt = next(r.prompt for r in provider.requests if r.task == "technique_map")
    review_prompt = next(r.prompt for r in provider.requests if r.task == "mitigate_and_review")
    assert "attack_behavior" not in mapping_prompt
    assert "attack_behavior" not in review_prompt
    assert "attack_behavior" not in result["threats"][0]


def test_current_mapping_prompt_judges_artifacts_by_role():
    from app.threats import CURRENT_MAPPING_PROMPT_VERSION
    assert CURRENT_MAPPING_PROMPT_VERSION == "independent-verbatim-role-v4"
    dfd = approved_dfd()
    provider = FakeProvider("m", outputs())
    service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd).generate(project(), dfd)
    prompt = next(r.prompt for r in provider.requests if r.task == "technique_map")
    assert "Judge an artifact by its role, not its exact name" in prompt
    assert "Each quote must be one continuous verbatim excerpt" in prompt
    older = FakeProvider("m", outputs())
    service(older, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd,
            mapping_prompt_version="independent-verbatim-v3").generate(project(), dfd)
    assert "by its role" not in next(r.prompt for r in older.requests if r.task == "technique_map")


def gap_fixture():
    """candidate-1 from enumeration; the gap check returns a distinct second candidate."""
    fixture = outputs()
    first = fixture["threat_enumerate"][0]["candidates"][0]
    second = {**deepcopy(first), "stride_category": "denial_of_service", "title": "Request flood",
              "scenario": "An attacker floods the Inference API with requests until it stops responding.",
              "attack_behavior": "flood a service with requests to exhaust it"}
    fixture["threat_gap_check"] = [{"candidates": [second]}]
    fixture["technique_map"].append({"mappings": {"candidate-2": deepcopy(fixture["technique_map"][0]["mappings"]["candidate-1"])}})
    fixture["technique_map"][1]["mappings"]["candidate-2"]["mitre_attack"]["attacker_action"] = "floods the Inference API"
    review = deepcopy(fixture["mitigate_and_review"][0]["reviews"]["candidate-1"])
    review.update(title=second["title"], scenario=second["scenario"])
    fixture["mitigate_and_review"].append({"reviews": {"candidate-2": review}})
    return fixture


def test_gap_check_adds_missing_threats_within_remaining_ceiling():
    dfd = approved_dfd()
    provider = FakeProvider("m", gap_fixture())
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd,
                        max_candidates=2, gap_check_max=3)
    result = generated.generate(project(), dfd)
    gap = next(r for r in provider.requests if r.task == "threat_gap_check")
    assert gap.response_schema["properties"]["candidates"]["maxItems"] == 1  # min(3, 2 - 1)
    assert "Request manipulation" in gap.prompt
    assert "missing" in gap.prompt and "ceiling, not a target" in gap.prompt
    # Run 4: "especially categories with no threat yet" produced filler denial-of-service threats.
    assert "Do not add a threat only to fill a STRIDE category" in gap.prompt
    assert "especially categories with no threat yet" not in gap.prompt
    assert "components with no threat yet" in gap.prompt
    assert gap.reasoning_effort == generated.enumeration_reasoning_effort
    assert [t["title"] for t in result["threats"]] == ["Request manipulation", "Request flood"]
    assert generated.gap_check == {"max_candidates": 1, "returned": 1}
    sources = [trace["enumeration_source"] for trace in generated.evaluation_traces]
    assert sources == ["enumeration", "gap_check"]


def test_gap_check_reserves_part_of_the_ceiling_from_enumeration():
    dfd = approved_dfd()
    provider = FakeProvider("m", outputs())
    provider.outputs["threat_gap_check"] = [{"candidates": []}]
    service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd,
            max_candidates=40, gap_check_max=8).generate(project(), dfd)
    enumeration = next(r for r in provider.requests if r.task == "threat_enumerate")
    gap = next(r for r in provider.requests if r.task == "threat_gap_check")
    # Enumeration may use 32 of 40; the gap check may add up to 8 (never more than a fifth of the ceiling).
    assert enumeration.response_schema["properties"]["candidates"]["maxItems"] == 32
    assert "Return at most 32 candidates" in enumeration.prompt
    assert gap.response_schema["properties"]["candidates"]["maxItems"] == 8


@pytest.mark.parametrize(("options"), [{"gap_check_max": 0}, {"gap_check_max": 3, "max_candidates": 1}])
def test_gap_check_is_skipped_when_disabled_or_ceiling_is_full(options):
    dfd = approved_dfd()
    provider = FakeProvider("m", outputs())
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd, **options)
    generated.generate(project(), dfd)
    assert not any(r.task == "threat_gap_check" for r in provider.requests)
    assert generated.gap_check == {"max_candidates": 0, "returned": 0}


class DuplicateVectorProvider(FakeProvider):
    """Embeds the two scenarios in two_candidate_mapping_fixture at a chosen cosine similarity."""

    def __init__(self, model, outputs, similarity):
        super().__init__(model, outputs)
        self.similarity = similarity
        self.embed_calls = []

    def embed(self, texts, task_type):
        self.embed_calls.append(list(texts))
        other = (1 - self.similarity ** 2) ** 0.5
        vectors = [[self.similarity, other] + [0.0] * 1534 if "twice" in text else [1.0, 0.0] + [0.0] * 1534
                   for text in texts]
        return EmbeddingResult(vectors=vectors, provider="openrouter",
                               model="openai/text-embedding-3-small", dimensions=1536)


def test_near_duplicate_on_related_target_is_recorded_and_not_mapped():
    dfd = approved_dfd()
    fixture = two_candidate_mapping_fixture({})
    provider = DuplicateVectorProvider("m", fixture, similarity=0.9)
    generated = service(provider, FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)]), dfd,
                        near_duplicate_similarity=0.8)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert [r.task for r in provider.requests].count("technique_map") == 1
    duplicate = generated.near_duplicate_candidates[0]
    assert duplicate["status"] == "near_duplicate"
    assert duplicate["duplicate_of_title"] == "Request manipulation"
    assert duplicate["similarity"] == pytest.approx(0.9)
    assert duplicate["scenario"].endswith("twice.")
    assert result["excluded_count"] == 0


def test_candidates_below_similarity_threshold_are_kept():
    dfd = approved_dfd()
    fixture = two_candidate_mapping_fixture({})
    first_review = fixture["mitigate_and_review"][0]["reviews"]["candidate-1"]
    fixture["mitigate_and_review"].append({"reviews": {"candidate-2": {
        **deepcopy(first_review), "scenario": "An attacker changes a request before processing twice."}}})
    provider = DuplicateVectorProvider("m", fixture, similarity=0.7)
    generated = service(provider, FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)]), dfd,
                        near_duplicate_similarity=0.8)
    assert len(generated.generate(project(), dfd)["threats"]) == 2
    assert generated.near_duplicate_candidates == []


def test_near_duplicate_decision_is_checkpointed_and_reused(tmp_path):
    from app.generation_checkpoint import GenerationCheckpoint
    dfd = approved_dfd()
    path = tmp_path / "run.json"
    checkpoint = GenerationCheckpoint(path, {"model": "m"})
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    first = DuplicateVectorProvider("m", two_candidate_mapping_fixture({}), similarity=0.9)
    service(first, graph, dfd, near_duplicate_similarity=0.8, checkpoint=checkpoint).generate(project(), dfd)
    assert [item["status"] for item in checkpoint.data["near_duplicates"]] == ["near_duplicate"]
    # A resumed attempt reuses the saved decision even if fresh embeddings would now disagree.
    resumed = DuplicateVectorProvider("m", {}, similarity=0.1)
    generated = service(resumed, graph, dfd, near_duplicate_similarity=0.8,
                        checkpoint=GenerationCheckpoint(path, {"model": "m"}, resume=True))
    assert len(generated.generate(project(), dfd)["threats"]) == 1
    assert resumed.requests == []
    assert all("twice" not in text for call in resumed.embed_calls for text in call)


def test_no_mapping_still_requires_and_accepts_non_technique_evidence():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    primary = FakeProvider("openai/gpt-5.4-mini", outputs())

    result = service(primary, graph, dfd).generate(project(), dfd)

    threat = result["threats"][0]
    assert threat["knowledge_evidence"] == [
        {"dataset": "capec", "external_id": "CAPEC-100", "name": "Knowledge CAPEC-100"}
    ]
    assert threat["mapping_decisions"][0]["status"] == "no_defensible_mapping"
    assert threat["mapping_decisions"][0]["technique_ids"] == []


def test_invented_mapping_id_is_validation_failure_and_never_falls_back():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs(mapping_id="T9999")
    invalid["technique_map"] = invalid["technique_map"] * 2
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)
    fallback = FakeProvider("deepseek/deepseek-v4.1-flash-1017", outputs())

    with pytest.raises(ThreatValidationError, match="invalid technique IDs: T9999"):
        service(primary, graph, dfd, fallback).generate(project(), dfd)

    assert fallback.requests == []


def test_retryable_primary_failure_restarts_complete_flow_with_fallback():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    failure = ProviderError("temporary", code="provider_timeout", retryable=True)
    primary_outputs = outputs()
    primary_outputs["threat_enumerate"] = [failure, failure]
    primary = FakeProvider("openai/gpt-5.4-mini", primary_outputs)
    fallback = FakeProvider("deepseek/deepseek-v4.1-flash-1017", outputs())

    result = service(primary, graph, dfd, fallback).generate(project(), dfd)

    assert result["model"] == "deepseek/deepseek-v4.1-flash-1017"
    assert [request.task for request in fallback.requests] == [
        "threat_enumerate",
        "technique_map",
        "mitigate_and_review",
    ]


def test_retryable_failure_does_not_restart_with_same_model():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    failure = ProviderError("temporary", code="provider_timeout", retryable=True)
    primary_outputs = outputs()
    primary_outputs["threat_enumerate"] = [failure, failure]
    primary = FakeProvider("deepseek/deepseek-v4.1-flash-1017", primary_outputs)
    fallback = FakeProvider("deepseek/deepseek-v4.1-flash-1017", outputs())

    with pytest.raises(ThreatOperationalError, match="temporary"):
        service(primary, graph, dfd, fallback).generate(project(), dfd)

    assert len(primary.requests) == 2
    assert fallback.requests == []


def test_publication_rechecks_exact_approved_dfd_identity():
    dfd = approved_dfd()
    changed = deepcopy(dfd)
    changed["dfd_version"] = 3
    changed["status"] = "draft"
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    primary = FakeProvider("openai/gpt-5.4-mini", outputs())

    with pytest.raises(ThreatPublicationError, match="changed during generation"):
        service(
            primary,
            graph,
            dfd,
            reload_dfd=lambda: {"dfd": changed},
        ).generate(project(), dfd)


def test_schema_invalid_stage_gets_one_correction_retry():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    corrected = outputs()
    corrected["threat_enumerate"] = [{"wrong": []}, *corrected["threat_enumerate"]]
    primary = FakeProvider("openai/gpt-5.4-mini", corrected)

    result = service(primary, graph, dfd).generate(project(), dfd)

    assert len([item for item in primary.requests if item.task == "threat_enumerate"]) == 2
    assert "CORRECTION REQUIRED" in primary.requests[1].prompt
    assert result["threats"][0]["title"] == "Request manipulation"


def test_nonretryable_primary_failure_does_not_fallback():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    primary_outputs = outputs()
    primary_outputs["threat_enumerate"] = [
        ProviderError("spend limit", code="spend_limit", retryable=False)
    ]
    primary = FakeProvider("openai/gpt-5.4-mini", primary_outputs)
    fallback = FakeProvider("deepseek/deepseek-v4.1-flash-1017", outputs())

    with pytest.raises(RuntimeError, match="spend limit"):
        service(primary, graph, dfd, fallback).generate(project(), dfd)
    assert fallback.requests == []


def test_ai_target_requires_exactly_one_atlas_decision():
    dfd = approved_dfd(ai=True)
    graph = FakeGraph([
        record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN),
        record(Dataset.ATLAS, "AML.T0001", RecordType.TECHNIQUE),
    ])
    invalid = outputs(ai=False)
    invalid["technique_map"] = invalid["technique_map"] * 2
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)

    with pytest.raises(ThreatValidationError, match="missing IDs: AML.T0001"):
        service(primary, graph, dfd, max_mapping_repairs=0).generate(project(ai=True), dfd)


def test_incorrect_risk_product_rejects_the_complete_set():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs()
    invalid["mitigate_and_review"][0]["reviews"]["candidate-1"]["score"] = 11
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)

    with pytest.raises(ThreatValidationError, match="risk score"):
        service(primary, graph, dfd).generate(project(), dfd)


def test_mapped_technique_is_always_included_in_published_evidence():
    dfd = approved_dfd()
    graph = FakeGraph([
        record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN),
        record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE),
    ])
    compatible = outputs(mapping_id="T1001", evidence_id="capec:CAPEC-100")
    primary = FakeProvider("openai/gpt-5.4-mini", compatible)

    result = service(primary, graph, dfd).generate(project(), dfd)

    assert {item["external_id"] for item in result["threats"][0]["knowledge_evidence"]} == {
        "CAPEC-100",
        "T1001",
    }


def test_duplicate_technique_judgments_are_rejected():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    repeated = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    judgments = repeated["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"]
    judgments.append(deepcopy(judgments[0]))
    repeated["technique_map"].append(deepcopy(repeated["technique_map"][0]))
    primary = FakeProvider("openai/gpt-5.4-mini", repeated)

    with pytest.raises(ThreatValidationError, match="duplicate IDs: T1001"):
        service(primary, graph, dfd, max_mapping_repairs=0).generate(project(), dfd)


def test_mapping_action_must_appear_in_scenario():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs()
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["attacker_action"] = "steals cloud credentials"
    invalid["technique_map"].append(deepcopy(invalid["technique_map"][0]))
    with pytest.raises(ThreatValidationError, match="attacker action is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd, max_mapping_repairs=0).generate(project(), dfd)


def test_selected_technique_requires_verifiable_technique_quote():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]["technique_quote"] = "invented behavior"
    invalid["technique_map"].append(deepcopy(invalid["technique_map"][0]))
    with pytest.raises(ThreatValidationError, match="technique quote is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


def test_selected_technique_requires_verifiable_scenario_quote():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]["scenario_quote"] = "steals a credential"
    invalid["technique_map"].append(deepcopy(invalid["technique_map"][0]))
    with pytest.raises(ThreatValidationError, match="scenario quote is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


def two_candidate_mapping_fixture(second_judgment_changes):
    """candidate-1 maps cleanly to T1001; candidate-2's yes verdict is altered."""
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    first = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    second = {**deepcopy(first), "scenario": "An attacker changes a request before processing twice."}
    fixture["threat_enumerate"][0]["candidates"] = [first, second]
    second_decisions = deepcopy(fixture["technique_map"][0]["mappings"]["candidate-1"])
    second_decisions["mitre_attack"]["judgments"][0].update(second_judgment_changes)
    fixture["technique_map"].append({"mappings": {"candidate-2": second_decisions}})
    return fixture


@pytest.mark.parametrize(("changes", "detail"), [
    ({"technique_quote": "Description ... T1001"}, "T1001: technique quote is absent"),
    ({"scenario_quote": "steals a credential"}, "T1001: scenario quote is absent"),
])
def test_unverifiable_quote_excludes_candidate_below_gate(changes, detail):
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", two_candidate_mapping_fixture(changes))
    generated = service(provider, graph, dfd, max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert result["excluded_count"] == 1
    excluded = generated.excluded_candidates[0]
    assert excluded["candidate_id"] == "candidate-2"
    assert excluded["status"] == "mapping_incomplete"
    assert excluded["reason"] == "unverifiable_quote"
    assert detail in excluded["detail"]
    assert generated.mapping_exclusion_rate == 0.5
    assert not any(request.task == "technique_map_repair" for request in provider.requests)


def test_unverifiable_quotes_above_gate_fail_publication():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = two_candidate_mapping_fixture({"technique_quote": "Description ... T1001"})
    with pytest.raises(ThreatValidationError, match="unverifiable_quote"):
        service(FakeProvider("deepseek/deepseek-v4.1-flash", fixture), graph, dfd,
                max_excluded_fraction=0.2).generate(project(), dfd)


def truncated_mapping(parsed_output):
    from app.providers.base import ProviderResult
    return ProviderResult(success=True, parsed_output=deepcopy(parsed_output), provider="openrouter",
                          model="deepseek/deepseek-v4.1-flash", latency_ms=1, finish_reason="length",
                          usage={"completion_tokens": 8192}, reasoning_tokens=7781)


def test_truncated_mapping_with_partial_content_retries_with_larger_cap():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    good = fixture["technique_map"][0]
    partial = deepcopy(good)
    partial["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]["technique_quote"] = None
    fixture["technique_map"] = [truncated_mapping(partial), good]
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, graph, dfd, mapping_reasoning_effort="high", mapping_max_output_tokens=8192)
    result = generated.generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]
    mapping_requests = [request for request in provider.requests if request.task == "technique_map"]
    assert [(r.reasoning_effort, r.max_output_tokens) for r in mapping_requests] == [("high", 8192), ("low", 32768)]
    assert not any(request.task == "technique_map_repair" for request in provider.requests)
    # The truncated body is never parsed into a mapping attempt.
    assert all(attempt["judgments"][0]["technique_quote"] for attempt in generated.mapping_attempts)


def test_truncated_mapping_twice_excludes_candidate_as_budget_exhausted():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = two_candidate_mapping_fixture({})
    good_first, good_second = fixture["technique_map"]
    fixture["technique_map"] = [good_first, truncated_mapping(good_second), truncated_mapping(good_second)]
    generated = service(FakeProvider("deepseek/deepseek-v4.1-flash", fixture), graph, dfd,
                        max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert generated.excluded_candidates[0]["candidate_id"] == "candidate-2"
    assert generated.excluded_candidates[0]["reason"] == "reasoning_budget_exhausted"


def test_truncated_repair_is_not_parsed_and_candidate_is_excluded():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE),
                       record(Dataset.ATTACK, "T1002", RecordType.TECHNIQUE)])
    fixture = two_candidate_mapping_fixture({})
    no_verdict = {"technique_id": "T1002", "fit": "no", "scenario_quote": "", "technique_quote": "",
                  "prerequisite": "not established", "prerequisite_quote": "", "reason": "No match"}
    fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"].append(no_verdict)
    repaired = {"mappings": {"candidate-2": {"mitre_attack": {
        "attacker_action": "changes a request before processing", "judgments": [no_verdict]}}}}
    fixture["technique_map_repair"] = [truncated_mapping(repaired)] * 2
    provider = FakeProvider("deepseek/deepseek-v4.1-flash", fixture)
    generated = service(provider, graph, dfd, max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert generated.excluded_candidates[0]["candidate_id"] == "candidate-2"
    assert "missing IDs: T1002" in generated.excluded_candidates[0]["reason"]


def test_verbatim_quote_rule_only_in_current_mapping_prompt():
    from app.threats import CURRENT_MAPPING_PROMPT_VERSION
    # The role-aware v4 prompt (ADR 0023) keeps v3's verbatim rule.
    assert CURRENT_MAPPING_PROMPT_VERSION == "independent-verbatim-role-v4"
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    rule = "do not abbreviate, paraphrase, or join fragments with an ellipsis"
    prompts = {}
    for version in ("independent-v2", CURRENT_MAPPING_PROMPT_VERSION):
        provider = FakeProvider("deepseek/deepseek-v4.1-flash", outputs(mapping_id="T1001", evidence_id="attack:T1001"))
        service(provider, graph, dfd, mapping_prompt_version=version).generate(project(), dfd)
        prompts[version] = next(r.prompt for r in provider.requests if r.task == "technique_map")
    assert rule in prompts[CURRENT_MAPPING_PROMPT_VERSION]
    assert rule not in prompts["independent-v2"]
    assert "Judge every supplied technique independently" in prompts["independent-v2"]
    assert service(FakeProvider("m", {}), graph, dfd).mapping_prompt_version == CURRENT_MAPPING_PROMPT_VERSION


def test_selected_technique_requires_scenario_evidence_for_prerequisite():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    judgment = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]
    judgment["prerequisite"] = "attacker can change the request"
    judgment["prerequisite_quote"] = ""
    provider = FakeProvider("openai/gpt-5.4", fixture)
    generated = service(provider, graph, dfd)
    result = generated.generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["status"] == "no_defensible_mapping"
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == []
    assert generated.evaluation_traces[0]["raw_proposed_ids"]["mitre_attack"] == ["T1001"]
    assert generated.evaluation_traces[0]["final_ids"]["mitre_attack"] == []
    assert [request.task for request in provider.requests].count("technique_map") == 1

    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    judgment = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]
    judgment["prerequisite"] = "attacker can change the request"
    judgment["prerequisite_quote"] = "changes a request"
    result = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]


def test_invalid_prerequisite_quote_does_not_spend_another_mapping_call():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    bad = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]
    bad["prerequisite"] = "attacker can change the request"
    bad["prerequisite_quote"] = "invented evidence"
    provider = FakeProvider("openai/gpt-5.4", fixture)
    result = service(provider, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == []
    assert [request.task for request in provider.requests].count("technique_map") == 1


@pytest.mark.parametrize("technique_id,definition", [
    ("T1496.004", "Adversaries may leverage a compromised SaaS application to complete resource-intensive tasks."),
    ("T1550.001", "Adversaries may use stolen application access tokens to access services."),
    ("T1565.002", "Adversaries may alter data en route to storage or other systems."),
    ("T1210", "Adversaries may exploit remote services to gain unauthorized access to internal systems."),
])
def test_explicit_definition_condition_requires_matching_scenario_evidence(technique_id, definition):
    dfd = approved_dfd()
    graph = FakeGraph([replace(record(Dataset.ATTACK, technique_id, RecordType.TECHNIQUE),
                               description=definition)])
    fixture = outputs(mapping_id=technique_id, evidence_id=f"attack:{technique_id}")
    judgment = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]
    judgment["technique_quote"] = definition
    judgment["prerequisite"] = "none required"
    judgment["prerequisite_quote"] = ""

    result = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)
    decision = result["threats"][0]["mapping_decisions"][0]
    assert decision["status"] == "no_defensible_mapping"
    assert decision["technique_ids"] == []


@pytest.mark.parametrize("definition,evidence", [
    ("Adversaries may leverage a compromised SaaS application.", "attacker-controlled SaaS application"),
    ("Adversaries may use stolen application access tokens.", "captures an application access token"),
    ("Adversaries may alter data en route to storage.", "modifies data in transit"),
    ("Adversaries may exploit remote services.", "exploits a vulnerable VPN service"),
    ("Adversaries may position themselves between devices to support follow-on Transmitted Data Manipulation.",
     "poisons routing so clients send requests to the wrong destination"),
])
def test_explicit_condition_guard_accepts_stated_equivalent_actions(definition, evidence):
    assert missing_explicit_definition_conditions(definition, evidence) == []


def test_application_replaces_model_candidate_ids_with_stable_internal_ids():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    compatible = outputs()
    compatible["threat_enumerate"][0]["candidates"][0]["candidate_id"] = "model-key"
    primary = FakeProvider("openai/gpt-5.4-mini", compatible)

    result = service(primary, graph, dfd).generate(project(), dfd)

    mapping_request = next(
        request for request in primary.requests if request.task == "technique_map"
    )
    assert mapping_request.response_schema["properties"]["mappings"]["required"] == [
        "candidate-1"
    ]
    assert result["threats"][0]["title"] == "Request manipulation"


def test_empty_review_evidence_is_rejected_before_publication():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs()
    bad_review = deepcopy(invalid["mitigate_and_review"][0])
    bad_review["reviews"]["candidate-1"]["evidence_ids"] = []
    invalid["mitigate_and_review"] = [bad_review, bad_review]
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)

    with pytest.raises(ThreatValidationError, match="mitigate_and_review output is invalid"):
        service(primary, graph, dfd).generate(project(), dfd)


def test_mapping_request_uses_strict_schema_response():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    compatible = outputs()
    primary = FakeProvider("openai/gpt-5.4-mini", compatible)

    result = service(primary, graph, dfd).generate(project(), dfd)

    mapping_request = next(
        request for request in primary.requests if request.task == "technique_map"
    )
    assert mapping_request.strict_schema_response is True
    assert "The top-level object must contain the required mappings object" in mapping_request.prompt
    assert "Do not return a query or an answer envelope" in mapping_request.prompt
    assert mapping_request.response_schema["properties"]["mappings"]["required"] == [
        "candidate-1"
    ]
    assert set(
        mapping_request.response_schema["properties"]["mappings"]["properties"]
    ) == {"candidate-1"}
    assert set(
        mapping_request.response_schema["properties"]["mappings"]["properties"]
        ["candidate-1"]["required"]
    ) == {"mitre_attack"}
    attack_decision_schema = mapping_request.response_schema["properties"]["mappings"][
        "properties"
    ]["candidate-1"]["properties"]["mitre_attack"]
    assert attack_decision_schema["required"] == ["attacker_action", "judgments"]
    assert "anyOf" not in attack_decision_schema
    assert "const" not in str(attack_decision_schema)
    review_request = next(
        request for request in primary.requests if request.task == "mitigate_and_review"
    )
    assert review_request.response_schema["properties"]["reviews"]["required"] == [
        "candidate-1"
    ]
    evidence_schema = review_request.response_schema["properties"]["reviews"][
        "properties"
    ]["candidate-1"]["properties"]["evidence_ids"]
    assert evidence_schema["minItems"] == 1
    assert evidence_schema["items"]["enum"] == ["capec:CAPEC-100"]
    assert result["threats"][0]["mapping_decisions"][0]["status"] == "no_defensible_mapping"


def test_mapping_receives_scenario_and_only_technique_shortlist():
    dfd = approved_dfd()
    graph = FakeGraph([
        record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE),
        record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN),
    ])
    primary = FakeProvider("openai/gpt-5.4-mini", outputs(mapping_id="T1001"))

    service(primary, graph, dfd).generate(project(), dfd)
    prompt = next(r.prompt for r in primary.requests if r.task == "technique_map")
    assert "scenario is the adversary behavior" in prompt
    assert "EVERY supplied" in prompt
    assert "Missing prerequisites" in prompt
    assert '"T1001"' in prompt
    assert '"CAPEC-100"' not in prompt


def test_mapper_must_account_for_every_shortlisted_technique():
    dfd = approved_dfd()
    graph = FakeGraph([
        record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE),
        record(Dataset.ATTACK, "T1002", RecordType.TECHNIQUE),
    ])
    incomplete = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    incomplete["technique_map"].append(deepcopy(incomplete["technique_map"][0]))
    primary = FakeProvider("openai/gpt-5.4-mini", incomplete)
    with pytest.raises(ThreatValidationError, match="missing IDs: T1002"):
        service(primary, graph, dfd, max_mapping_repairs=0).generate(project(), dfd)

    complete = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    complete["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"].append({
        "technique_id": "T1002", "fit": "no", "scenario_quote": "", "technique_quote": "",
        "prerequisite": "not established", "prerequisite_quote": "", "reason": "The behavior does not match.",
    })
    primary = FakeProvider("openai/gpt-5.4-mini", complete)
    result = service(primary, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]


def test_mapper_cannot_judge_same_technique_twice():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"].append({
        "technique_id": "T1001", "fit": "no", "scenario_quote": "", "technique_quote": "",
        "prerequisite": "not established", "prerequisite_quote": "", "reason": "No fit.",
    })
    invalid["technique_map"].append(deepcopy(invalid["technique_map"][0]))
    with pytest.raises(ThreatValidationError, match="duplicate IDs: T1001"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd, max_mapping_repairs=0).generate(project(), dfd)


def test_no_mapping_can_reject_every_supplied_technique():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    complete = outputs(evidence_id="attack:T1001")
    complete["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"] = [{
        "technique_id": "T1001", "fit": "no", "scenario_quote": "", "technique_quote": "",
        "prerequisite": "not established", "prerequisite_quote": "", "reason": "No matching behavior.",
    }]
    result = service(FakeProvider("openai/gpt-5.4-mini", complete), graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["status"] == "no_defensible_mapping"


def test_many_candidates_are_mapped_in_small_batches():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    fixture = outputs()
    original = fixture["threat_enumerate"][0]["candidates"][0]
    fixture["threat_enumerate"][0]["candidates"] = [deepcopy(original) for _ in range(4)]
    decision = fixture["technique_map"][0]["mappings"]["candidate-1"]
    fixture["technique_map"] = [
        {"mappings": {f"candidate-{i}": deepcopy(decision) for i in range(1, 4)}},
        {"mappings": {"candidate-4": deepcopy(decision)}},
    ]
    review = fixture["mitigate_and_review"][0]["reviews"]["candidate-1"]
    fixture["mitigate_and_review"] = [
        {"reviews": {f"candidate-{i}": deepcopy(review) for i in range(1, 4)}},
        {"reviews": {"candidate-4": deepcopy(review)}},
    ]
    primary = FakeProvider("openai/gpt-5.4-mini", fixture)

    result = service(primary, graph, dfd, mapping_batch_size=3).generate(project(), dfd)

    mapping_requests = [request for request in primary.requests if request.task == "technique_map"]
    assert len(mapping_requests) == 2
    assert mapping_requests[0].response_schema["properties"]["mappings"]["required"] == [
        "candidate-1", "candidate-2", "candidate-3",
    ]
    assert mapping_requests[1].response_schema["properties"]["mappings"]["required"] == ["candidate-4"]
    review_requests = [request for request in primary.requests if request.task == "mitigate_and_review"]
    assert len(review_requests) == 2
    assert review_requests[0].response_schema["properties"]["reviews"]["required"] == [
        "candidate-1", "candidate-2", "candidate-3",
    ]
    assert review_requests[1].response_schema["properties"]["reviews"]["required"] == ["candidate-4"]
    assert len(result["threats"]) == 4


def test_missing_verdict_is_repaired_only_for_that_id_and_counted():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE),
                       record(Dataset.ATTACK, "T1002", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    fixture["technique_map_repair"] = [{"mappings": {"candidate-1": {"mitre_attack": {
        "attacker_action": "changes a request",
        "judgments": {"T1002": {"fit": "no", "scenario_quote": "", "technique_quote": "",
                                "prerequisite": "not established", "prerequisite_quote": "",
                                "reason": "Behavior differs."}},
    }}}}]
    calls = []
    provider = FakeProvider("openai/gpt-5.4-mini", fixture)
    generated = service(provider, graph, dfd, run_recorder=lambda **values: calls.append(values))
    result = generated.generate(project(), dfd)
    assert result["excluded_count"] == 0
    assert [request.task for request in provider.requests].count("technique_map_repair") == 1
    assert provider.requests[2].response_schema["properties"]["mappings"]["properties"]["candidate-1"]["properties"]["mitre_attack"]["properties"]["judgments"]["required"] == ["T1002"]
    assert len(generated.mapping_attempts) == 2
    assert any(call["task"] == "technique_map_repair" and call["latency_ms"] >= 0 for call in calls)


def test_incomplete_candidate_is_excluded_below_configured_limit():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    original = fixture["threat_enumerate"][0]["candidates"][0]
    fixture["threat_enumerate"][0]["candidates"] = [deepcopy(original), deepcopy(original)]
    complete = fixture["technique_map"][0]["mappings"]["candidate-1"]
    incomplete = deepcopy(complete)
    incomplete["mitre_attack"]["judgments"] = []
    fixture["technique_map"] = [fixture["technique_map"][0],
                               {"mappings": {"candidate-2": incomplete}}]
    provider = FakeProvider("openai/gpt-5.4-mini", fixture)
    generated = service(provider, graph, dfd, max_mapping_repairs=0,
                        max_excluded_fraction=0.5)
    result = generated.generate(project(), dfd)
    assert len(result["threats"]) == 1
    assert result["excluded_count"] == 1
    assert generated.excluded_candidates[0]["status"] == "mapping_incomplete"
    assert "missing IDs: T1001" in generated.excluded_candidates[0]["reason"]


def test_checkpoint_resume_skips_successful_enumeration_and_mapping_inputs(tmp_path):
    from app.generation_checkpoint import GenerationCheckpoint
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    path = tmp_path / "generation.json"
    identity = {"dfd": dfd["dfd_id"], "model": "openai/gpt-5.4-mini", "graph": "snapshot-1"}
    failed = outputs()
    error = ProviderError("temporary", code="provider_timeout", retryable=True)
    failed["technique_map"] = [error, error]
    with pytest.raises(ThreatOperationalError):
        service(FakeProvider("openai/gpt-5.4-mini", failed), graph, dfd,
                checkpoint=GenerationCheckpoint(path, identity)).generate(project(), dfd)
    resumed_provider = FakeProvider("openai/gpt-5.4-mini", outputs())
    resumed = service(resumed_provider, graph, dfd,
                      checkpoint=GenerationCheckpoint(path, identity, resume=True))
    assert resumed.generate(project(), dfd)["threats"]
    assert [request.task for request in resumed_provider.requests] == ["technique_map", "mitigate_and_review"]
    with pytest.raises(ValueError, match="does not match"):
        GenerationCheckpoint(path, {**identity, "graph": "snapshot-2"}, resume=True)


class CandidateKeyedProvider(FakeProvider):
    """Thread-safe fake that answers mapping/review by the candidate in the request schema.

    With `barrier`, every mapping and review call waits until `barrier.parties` calls are
    in flight at once, so a sequential run fails with BrokenBarrierError.
    """

    def __init__(self, model, fixture, mappings, reviews, *, barrier=None, fail_mapping_for=()):
        super().__init__(model, fixture)
        import threading
        self.lock = threading.Lock()
        self.mappings, self.reviews = mappings, reviews
        self.barrier = barrier
        self.fail_mapping_for = set(fail_mapping_for)

    def generate_structured(self, request):
        if request.task not in ("technique_map", "mitigate_and_review"):
            with self.lock:
                return super().generate_structured(request)
        with self.lock:
            self.requests.append(request)
        if self.barrier is not None:
            self.barrier.wait(timeout=5)
        key = "mappings" if request.task == "technique_map" else "reviews"
        (candidate_id,) = request.response_schema["properties"][key]["required"]
        if request.task == "technique_map":
            if candidate_id in self.fail_mapping_for:
                raise ProviderError("down", code="provider_request_failed", retryable=False)
            return {"mappings": {candidate_id: deepcopy(self.mappings[candidate_id])}}
        return {"reviews": {candidate_id: deepcopy(self.reviews[candidate_id])}}


def keyed_two_candidate_setup():
    fixture = outputs()
    first = deepcopy(fixture["threat_enumerate"][0]["candidates"][0])
    second = {**deepcopy(first), "title": "Second manipulation",
              "scenario": "An attacker changes a request before processing twice."}
    fixture["threat_enumerate"][0]["candidates"] = [first, second]
    decision = fixture["technique_map"][0]["mappings"]["candidate-1"]
    review = fixture["mitigate_and_review"][0]["reviews"]["candidate-1"]
    mappings = {"candidate-1": decision, "candidate-2": deepcopy(decision)}
    reviews = {"candidate-1": review,
               "candidate-2": {**deepcopy(review), "title": second["title"], "scenario": second["scenario"]}}
    return fixture, mappings, reviews


def test_mapping_and_review_calls_run_in_parallel_and_publish_in_candidate_order():
    import threading
    dfd = approved_dfd()
    fixture, mappings, reviews = keyed_two_candidate_setup()
    provider = CandidateKeyedProvider("deepseek/deepseek-v4.1-flash", fixture, mappings, reviews,
                                      barrier=threading.Barrier(2))
    generated = service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]),
                        dfd, parallel_calls=2)
    result = generated.generate(project(), dfd)
    assert [threat["title"] for threat in result["threats"]] == ["Request manipulation", "Second manipulation"]
    assert [r.task for r in provider.requests].count("technique_map") == 2
    assert [r.task for r in provider.requests].count("mitigate_and_review") == 2


def test_parallel_checkpoint_keys_are_per_candidate_and_resume_only_failed_work(tmp_path):
    from app.generation_checkpoint import GenerationCheckpoint
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    path = tmp_path / "generation.json"
    identity = {"dfd": dfd["dfd_id"], "model": "deepseek/deepseek-v4.1-flash"}
    fixture, mappings, reviews = keyed_two_candidate_setup()
    failing = CandidateKeyedProvider("deepseek/deepseek-v4.1-flash", deepcopy(fixture), mappings, reviews,
                                     fail_mapping_for={"candidate-2"})
    with pytest.raises(ThreatOperationalError):
        service(failing, graph, dfd, parallel_calls=2,
                checkpoint=GenerationCheckpoint(path, identity)).generate(project(), dfd)
    stages = GenerationCheckpoint(path, identity, resume=True).data["stages"]
    assert "technique_map-candidate-1" in stages
    assert "technique_map-candidate-2" not in stages

    resumed_provider = CandidateKeyedProvider("deepseek/deepseek-v4.1-flash", deepcopy(fixture), mappings, reviews)
    result = service(resumed_provider, graph, dfd, parallel_calls=2,
                     checkpoint=GenerationCheckpoint(path, identity, resume=True)).generate(project(), dfd)
    assert len(result["threats"]) == 2
    mapped = [r.response_schema["properties"]["mappings"]["required"]
              for r in resumed_provider.requests if r.task == "technique_map"]
    assert mapped == [["candidate-2"]]
    assert not any(r.task == "threat_enumerate" for r in resumed_provider.requests)


def test_parallel_run_still_enforces_run_cost_ceiling():
    dfd = approved_dfd()
    fixture, mappings, reviews = keyed_two_candidate_setup()
    provider = CandidateKeyedProvider("deepseek/deepseek-v4.1-flash", fixture, mappings, reviews)
    provider._estimated_max_cost = lambda request: 1.0 if request.task == "technique_map" else 0.0
    with pytest.raises(ThreatOperationalError, match="cost ceiling"):
        service(provider, FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)]), dfd,
                parallel_calls=2, max_run_cost_usd=0.5).generate(project(), dfd)
    assert not any(r.task == "technique_map" for r in provider.requests)


def test_mapping_uses_position_checked_array_when_provider_rejects_keyed_schema():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    rejected_schema = ProviderError("schema unsupported (HTTP 400: response_format)",
                                    code="provider_request_failed", retryable=False)
    fixture["technique_map"] = [rejected_schema, fixture["technique_map"][0]]
    provider = FakeProvider("openai/gpt-5.4-mini", fixture)
    result = service(provider, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]
    requests = [request for request in provider.requests if request.task == "technique_map"]
    assert requests[0].strict_schema_response is True
    assert requests[1].strict_schema_response is False
    ordered = requests[1].response_schema["properties"]["mappings"]["properties"]["candidate-1"]["properties"]["mitre_attack"]["properties"]["judgments"]
    assert ordered["minItems"] == ordered["maxItems"] == 1
    assert ordered["prefixItems"][0]["properties"]["technique_id"]["enum"] == ["T1001"]


def test_review_cannot_change_threat_meaning_after_mapping():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    changed = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    changed["mitigate_and_review"][0]["reviews"]["candidate-1"]["scenario"] = "Different attack behavior"
    primary = FakeProvider("openai/gpt-5.4-mini", changed)

    result = service(primary, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["scenario"] == "An attacker changes a request before processing."


def test_missing_attack_description_claim_does_not_override_derived_selection():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"] = [{
        "technique_id": "T1001", "fit": "no", "scenario_quote": "", "technique_quote": "",
        "prerequisite": "not established", "prerequisite_quote": "", "reason": "No attack description was provided",
    }]
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)

    result = service(primary, graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["status"] == "no_defensible_mapping"


@pytest.mark.parametrize("unexpected", ["query", "answer"])
def test_mapping_envelopes_remain_rejected_by_application_validation(unexpected):
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs()
    bad_output = {unexpected: "not the required mappings object"}
    invalid["technique_map"] = [bad_output, bad_output]
    primary = FakeProvider("openai/gpt-5.4-mini", invalid)

    with pytest.raises(ThreatValidationError, match="technique_map output is invalid"):
        service(primary, graph, dfd).generate(project(), dfd)
