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
    ThreatPublicationError,
    ThreatValidationError,
    derive_dfd_targets,
    missing_explicit_definition_conditions,
    prefer_specific_technique_ids,
)


def test_parent_technique_is_removed_when_specific_child_is_selected():
    assert prefer_specific_technique_ids(["T1499", "T1499.002", "T1499.003"]) == [
        "T1499.002", "T1499.003",
    ]
    assert prefer_specific_technique_ids(["T1565"]) == ["T1565"]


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
    result = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1499.002"]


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

    def expand_one_hop(self, seed_logical_ids, relationship_types, limit):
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


def service(primary, graph, dfd, fallback=None, reload_dfd=None):
    return ThreatGenerationService(
        primary_provider=primary,
        fallback_provider=fallback,
        graph=graph,
        reload_dfd=reload_dfd or (lambda: {"dfd": deepcopy(dfd)}),
        retry_delay_seconds=0,
    )


def test_ai_target_derivation_covers_nodes_flows_and_boundaries():
    targets = derive_dfd_targets(approved_dfd(ai=True))
    assert targets["process-1"].is_ai_target is True
    assert targets["flow-1"].is_ai_target is True
    assert targets["boundary-1"].is_ai_target is True
    assert targets["client-1"].is_ai_target is False


def test_attacker_scenario_vector_techniques_are_prioritized_with_bounded_shortlist(monkeypatch):
    dfd = approved_dfd()
    candidate = outputs()["threat_enumerate"][0]["candidates"][0]
    techniques = [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE) for number in range(1001, 1015)]
    context = record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)
    calls = []

    def fake_retrieve(request, provider, graph, settings, *, mode):
        calls.append((request.query, request.seed_type, mode))
        if request.seed_type is SearchSeedType.ATTACK_TECHNIQUE:
            return techniques
        return [context, *techniques]

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    generated = service(FakeProvider("openai/gpt-5.4-mini", outputs()), FakeGraph([]), dfd)
    evidence = generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])

    assert calls[0] == (candidate["scenario"], SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.VECTOR_EXPANDED)
    assert calls[1][1:] == (SearchSeedType.THREAT_CONTEXT, RetrievalMode.HYBRID_EXPANDED)
    assert [item.external_id for item in evidence if item.dataset is Dataset.ATTACK] == [f"T{number:04d}" for number in range(1001, 1013)]
    assert context in evidence


def test_quota_exhaustion_retrieval_reserves_one_slot_for_targeted_lexical_match(monkeypatch):
    dfd = approved_dfd()
    candidate = outputs()["threat_enumerate"][0]["candidates"][0]
    candidate["scenario"] = (
        "An attacker triggers repeated orchestrations and connector retries that "
        "consume Logic Apps quotas and execution resources."
    )
    candidate["stride_category"] = "denial_of_service"
    vector = [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE)
              for number in range(1001, 1013)]
    exhaustion = replace(record(Dataset.ATTACK, "T1499.003", RecordType.TECHNIQUE),
                         name="Application Exhaustion Flood")
    calls = []

    def fake_retrieve(request, provider, graph, settings, *, mode):
        calls.append((request.query, request.seed_type, mode))
        if mode is RetrievalMode.VECTOR_EXPANDED:
            return vector
        if mode is RetrievalMode.LEXICAL:
            return [exhaustion]
        return []

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    generated = service(FakeProvider("openai/gpt-5.4", outputs()), FakeGraph([]), dfd)
    evidence = generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])

    assert calls[1] == ("Application Exhaustion Flood", SearchSeedType.ATTACK_TECHNIQUE, RetrievalMode.LEXICAL)
    assert len([item for item in evidence if item.dataset is Dataset.ATTACK]) == 12
    assert exhaustion in evidence
    assert vector[-1] not in evidence


def test_duplicate_targeted_match_does_not_shrink_vector_shortlist(monkeypatch):
    dfd = approved_dfd()
    candidate = outputs()["threat_enumerate"][0]["candidates"][0]
    candidate["stride_category"] = "denial_of_service"
    candidate["scenario"] = "Repeated connector retries consume execution resources and quotas."
    target = replace(record(Dataset.ATTACK, "T1499.003", RecordType.TECHNIQUE),
                     name="Application Exhaustion Flood")
    vector = [target] + [record(Dataset.ATTACK, f"T{number:04d}", RecordType.TECHNIQUE)
                         for number in range(1001, 1012)]

    def fake_retrieve(request, provider, graph, settings, *, mode):
        return vector if mode is RetrievalMode.VECTOR_EXPANDED else ([target] if mode is RetrievalMode.LEXICAL else [])

    monkeypatch.setattr("app.threats.retrieve_evidence", fake_retrieve)
    generated = service(FakeProvider("openai/gpt-5.4", outputs()), FakeGraph([]), dfd)
    evidence = generated._retrieve_candidate_evidence(None, candidate, derive_dfd_targets(dfd)["process-1"])
    assert [item.external_id for item in evidence] == [item.external_id for item in vector]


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

    with pytest.raises(ThreatValidationError, match="account for every supplied technique"):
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

    with pytest.raises(ThreatValidationError, match="technique_map output is invalid"):
        service(primary, graph, dfd).generate(project(ai=True), dfd)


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
    primary = FakeProvider("openai/gpt-5.4-mini", repeated)

    with pytest.raises(ThreatValidationError, match="account for every supplied technique"):
        service(primary, graph, dfd).generate(project(), dfd)


def test_mapping_action_must_appear_in_scenario():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.CAPEC, "CAPEC-100", RecordType.ATTACK_PATTERN)])
    invalid = outputs()
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["attacker_action"] = "steals cloud credentials"
    with pytest.raises(ThreatValidationError, match="attacker action is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


def test_selected_technique_requires_verifiable_technique_quote():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]["technique_quote"] = "invented behavior"
    with pytest.raises(ThreatValidationError, match="technique quote is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


def test_selected_technique_requires_verifiable_scenario_quote():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    invalid = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    invalid["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]["scenario_quote"] = "steals a credential"
    with pytest.raises(ThreatValidationError, match="scenario quote is absent"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


def test_selected_technique_requires_scenario_evidence_for_prerequisite():
    dfd = approved_dfd()
    graph = FakeGraph([record(Dataset.ATTACK, "T1001", RecordType.TECHNIQUE)])
    fixture = outputs(mapping_id="T1001", evidence_id="attack:T1001")
    judgment = fixture["technique_map"][0]["mappings"]["candidate-1"]["mitre_attack"]["judgments"][0]
    judgment["prerequisite"] = "attacker can change the request"
    judgment["prerequisite_quote"] = ""
    with pytest.raises(ThreatValidationError, match="prerequisite quote is absent"):
        service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)

    judgment["prerequisite_quote"] = "changes a request"
    result = service(FakeProvider("openai/gpt-5.4", fixture), graph, dfd).generate(project(), dfd)
    assert result["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]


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
    primary = FakeProvider("openai/gpt-5.4-mini", incomplete)
    with pytest.raises(ThreatValidationError, match="account for every supplied technique"):
        service(primary, graph, dfd).generate(project(), dfd)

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
    with pytest.raises(ThreatValidationError, match="account for every supplied technique"):
        service(FakeProvider("openai/gpt-5.4-mini", invalid), graph, dfd).generate(project(), dfd)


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

    result = service(primary, graph, dfd).generate(project(), dfd)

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
