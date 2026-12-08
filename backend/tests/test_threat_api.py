from copy import deepcopy
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.providers.base import ProviderError
from app.db import DfdPublicationConflict
from app.knowledge.mapping import MappingFramework
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import GraphSearchRecord
from app.main import create_app
from app.providers.base import EmbeddingResult


class ApiProvider:
    name = "openrouter"
    model = "openai/gpt-5.4-mini"

    def __init__(self):
        self.requests = []

    def generate_structured(self, request):
        self.requests.append(request)
        if request.task == "threat_enumerate":
            return {
                "candidates": [{
                    "candidate_id": "provider-key", "target_id": "p1", "target_type": "process",
                    "stride_category": "spoofing", "title": "Spoofed caller",
                    "scenario": "An attacker impersonates a caller.",
                    "impact": "Unauthorized access.", "rationale": "The process accepts calls.",
                    "attack_behavior": "impersonate a legitimate caller to a service",
                }]
            }
        if request.task == "threat_gap_check":
            return {"candidates": []}
        if request.task == "technique_map":
            return {
                "mappings": {"candidate-1": {"mitre_attack": {
                    "attacker_action": "impersonates a caller", "judgments": [],
                }}}
            }
        return {
            "reviews": {"candidate-1": {
                "decision": "keep", "title": "Spoofed caller",
                "scenario": "An attacker impersonates a caller.", "impact": "Unauthorized access.",
                "rationale": "The process accepts calls.",
                "mitigations": ["Require strong caller authentication."],
                "likelihood": 2, "risk_impact": 4, "score": 8,
                "risk_rationale": "Authentication limits but does not remove exposure.",
                "evidence_ids": ["capec:CAPEC-100"],
            }}
        }

    def embed(self, texts, task_type):
        return EmbeddingResult(
            vectors=[[0.0] * 1536 for _ in texts], provider="openrouter",
            model="openai/text-embedding-3-small", dimensions=1536,
        )


class ApiGraph:
    def __init__(self):
        self.item = GraphSearchRecord(
            logical_id="capec:CAPEC-100", dataset=Dataset.CAPEC,
            external_id="CAPEC-100", name="Overflow Buffers",
            description="Example attack pattern", record_type=RecordType.ATTACK_PATTERN,
            active=True, revoked=False, source_version="test", score=1.0,
        )

    def lexical_search(self, query, datasets, limit):
        return [self.item] if Dataset.CAPEC in datasets else []

    def vector_search(self, vector, datasets, limit):
        return []

    def expand_one_hop(self, seed_logical_ids, relationship_types, limit, query_vector=None):
        return []

    def relationships_within(self, logical_ids, relationship_types, limit):
        return []

    def resolve_mapping_target(self, framework: MappingFramework, external_id):
        return None


def dfd(status="approved"):
    value = {
        "schema_version": "0.2.0", "project_id": "placeholder", "dfd_id": "dfd-1",
        "dfd_version": 1, "status": status, "title": "Service", "system_types": ["web"],
        "source_documents": [],
        "nodes": [{
            "id": "p1", "kind": "process", "name": "API", "description": "Accepts calls",
            "is_ai_component": False,
            "provenance": {"origin": "user_added", "rationale": "", "evidence": [], "confidence": "not_applicable"},
        }],
        "data_flows": [], "trust_boundaries": [], "assumptions": [],
    }
    if status == "approved":
        value["approved_at"] = "2026-11-30T10:00:00+00:00"
    return value


def client_for(tmp_path: Path, provider=None, *, capture=False, **settings_overrides):
    settings = Settings(
        database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads",
        provider_retry_delay_seconds=0,
        evaluation_capture_dir=(tmp_path / "evaluation-captures") if capture else None,
        threat_checkpoint_dir=tmp_path / "generation-checkpoints",
        **settings_overrides,
    )
    return TestClient(create_app(settings, provider=provider, graph=ApiGraph()))


def test_opt_in_evaluation_capture_is_saved_with_published_threats(tmp_path):
    import json
    client = client_for(tmp_path, ApiProvider(), capture=True)
    project, _ = configured_project(client)
    response = client.post(f"/api/projects/{project['id']}/threats/generate")
    assert response.status_code == 201
    result = response.json()
    capture = json.loads((tmp_path / "evaluation-captures" / f"{result['threat_set_id']}.json").read_text())
    assert capture["status"] == "published"
    assert capture["run_id"] == result["threat_set_id"]
    assert capture["traces"][0]["threat_id"] == result["threats"][0]["threat_id"]
    assert capture["traces"][0]["retrieved_shortlist"]
    assert capture["mapping_attempts"][0]["candidate_id"] == "candidate-1"
    assert capture["mapping_attempts"][0]["judgments"] == []
    assert client.app.state.database.list_mapping_attempts(result["threat_set_id"]) == capture["mapping_attempts"]
    assert result["excluded_count"] == 0
    assert client.app.state.database.list_excluded_candidates(result["threat_set_id"]) == []
    # Enumeration, gap check, mapping, and review.
    assert [run["task"] for run in capture["operational"]["model_runs"]] == [
        "threat_enumerate", "threat_gap_check", "technique_map", "mitigate_and_review"]
    assert capture["gap_check"] == {"max_candidates": 5, "returned": 0}
    assert capture["near_duplicate_candidates"] == []


def test_checkpoint_resume_is_explicit_and_completed_run_cannot_be_reused(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, _ = configured_project(client)
    endpoint = f"/api/projects/{project['id']}/threats/generate"
    assert client.post(endpoint, params={"resume_checkpoint": True}).status_code == 409
    assert provider.requests == []
    assert client.post(endpoint).status_code == 201
    assert client.post(endpoint, params={"resume_checkpoint": True}).status_code == 409
    assert client.post(endpoint).status_code == 201
    assert [request.task for request in provider.requests].count("threat_enumerate") == 2


def test_fresh_checkpoint_binds_candidate_budget_and_refuses_older_format(tmp_path):
    import json

    class FailingMappingProvider(ApiProvider):
        def generate_structured(self, request):
            if request.task == "technique_map":
                raise ProviderError("down", code="provider_timeout", retryable=True)
            return super().generate_structured(request)

    initial = FailingMappingProvider()
    client = client_for(tmp_path, initial, threat_max_candidates=7)
    project, _ = configured_project(client)
    endpoint = f"/api/projects/{project['id']}/threats/generate"
    assert client.post(endpoint).status_code == 502
    checkpoint_path = next((tmp_path / "generation-checkpoints").glob("*.json"))
    checkpoint = json.loads(checkpoint_path.read_text())
    assert checkpoint["identity"]["max_candidates"] == 7
    assert checkpoint["identity"]["generation_format"] == 3
    assert checkpoint["identity"]["gap_check_max"] == 5
    assert checkpoint["identity"]["near_duplicate_similarity"] == 0.8
    enum_request = next(r for r in initial.requests if r.task == "threat_enumerate")
    # The gap check reserves one fifth of the ceiling (7 // 5 = 1) from enumeration.
    assert "Return at most 6 candidates" in enum_request.prompt

    checkpoint["identity"].pop("generation_format")
    checkpoint_path.write_text(json.dumps(checkpoint))
    response = client_for(tmp_path, ApiProvider()).post(endpoint, params={"resume_checkpoint": True})
    assert response.status_code == 409
    assert "older generation format" in response.json()["detail"]


def test_legacy_low_effort_checkpoint_resumes_only_failed_mapping_batch(tmp_path):
    import json
    from app.generation_checkpoint import digest
    from app.providers.base import ProviderResult

    class EmptyMappingProvider(ApiProvider):
        def generate_structured(self, request):
            if request.task == "technique_map":
                self.requests.append(request)
                return ProviderResult(success=False, parsed_output=None, provider=self.name,
                                      model=self.model, latency_ms=1, error_code="empty_response",
                                      error_message="OpenRouter returned no text", retryable=True)
            return super().generate_structured(request)

    initial = EmptyMappingProvider()
    client = client_for(tmp_path, initial, threat_enumeration_reasoning_effort="low")
    project, _ = configured_project(client)
    endpoint = f"/api/projects/{project['id']}/threats/generate"
    assert client.post(endpoint).status_code == 502
    checkpoint_path = next((tmp_path / "generation-checkpoints").glob("*.json"))
    checkpoint = json.loads(checkpoint_path.read_text())
    checkpoint["identity"].pop("stage_settings")
    for run in checkpoint["model_runs"]:
        for call in run.get("call_details", []):
            call.pop("error_code", None)
    for key, task in (("00001-threat_enumerate", "threat_enumerate"), ("00002-threat_gap_check", "threat_gap_check")):
        stage_request = next(request for request in initial.requests if request.task == task)
        checkpoint["stages"][key]["request_digest"] = digest({
            "model": initial.model, "task": stage_request.task,
            "prompt": stage_request.prompt, "schema": stage_request.response_schema,
        })
    checkpoint_path.write_text(json.dumps(checkpoint))

    resumed_provider = ApiProvider()
    resumed = client_for(tmp_path, resumed_provider)
    response = resumed.post(endpoint, params={"resume_checkpoint": True,
                                              "resume_mapping_effort": "low",
                                              "resume_mapping_max_tokens": 32768})
    assert response.status_code == 201, response.text
    assert [request.task for request in resumed_provider.requests] == ["technique_map", "mitigate_and_review"]
    assert resumed_provider.requests[0].reasoning_effort == "low"
    assert resumed_provider.requests[0].max_output_tokens == 32768
    assert resumed_provider.requests[1].reasoning_effort is None
    assert json.loads(checkpoint_path.read_text())["resume_mapping_overrides"][0]["max_tokens"] == 32768
    assert response.json()["stage_settings"]["enumeration"]["reasoning_effort"] == "low"
    assert response.json()["stage_settings"]["mapping"] == {"reasoning_effort": None, "max_tokens": 8192}
    assert response.json()["empty_response_rate"] is None


def test_rejected_capture_records_safe_validation_reason(tmp_path):
    import json
    class BadMapProvider(ApiProvider):
        def generate_structured(self, request):
            result = super().generate_structured(request)
            if request.task == "technique_map":
                result["mappings"]["candidate-1"]["mitre_attack"]["attacker_action"] = "unrelated action"
            return result
    client = client_for(tmp_path, BadMapProvider(), capture=True)
    project, _ = configured_project(client)
    response = client.post(f"/api/projects/{project['id']}/threats/generate")
    assert response.status_code == 422
    files = list((tmp_path / "evaluation-captures").glob("*.json"))
    assert len(files) == 1
    capture = json.loads(files[0].read_text())
    assert "attacker action is absent" in capture["error_message"]


def configured_project(client, *, status="approved"):
    project = client.post("/api/projects", json={"name": "Service"}).json()
    client.put(
        f"/api/projects/{project['id']}/settings",
        json={"system_types": ["web"], "frameworks": ["stride", "mitre_attack"]},
    )
    client.post(
        f"/api/projects/{project['id']}/cloud-consent",
        json={"provider": "openrouter", "acknowledged": True},
    )
    value = dfd(status)
    value["project_id"] = project["id"]
    client.app.state.database.save_dfd(
        project["id"], value, {"positions": {}}, "2026-11-30T10:00:00+00:00"
    )
    return project, value


def test_threat_generation_uses_deepseek_without_default_fallback(tmp_path, monkeypatch):
    settings = Settings(database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads",
                        threat_checkpoint_dir=tmp_path / "checkpoints", openrouter_api_key="test-key",
                        openrouter_model="deepseek/deepseek-v4.1-flash",
                        openrouter_dfd_model="qwen/qwen3.8-flash",
                        openrouter_fallback_model=None, provider_retry_delay_seconds=0)
    selected = []

    def provider_factory(**kwargs):
        selected.append(kwargs)
        provider = ApiProvider()
        provider.model = kwargs["model"]
        return provider

    monkeypatch.setattr("app.main.OpenRouterProvider", provider_factory)
    client = TestClient(create_app(settings, graph=ApiGraph()))
    project, _ = configured_project(client)
    response = client.post(f"/api/projects/{project['id']}/threats/generate")
    assert response.status_code == 201
    assert response.json()["model"] == "deepseek/deepseek-v4.1-flash"
    assert [item["model"] for item in selected] == ["deepseek/deepseek-v4.1-flash"]
    assert selected[0]["reasoning_effort"] == "high"


def test_threat_generation_requires_approved_dfd_before_provider_call(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, _ = configured_project(client, status="draft")

    response = client.post(f"/api/projects/{project['id']}/threats/generate")

    assert response.status_code == 409
    assert provider.requests == []


def test_generated_threat_set_persists_across_app_reopen(tmp_path):
    provider = ApiProvider()
    first = client_for(tmp_path, provider)
    project, _ = configured_project(first)

    generated = first.post(f"/api/projects/{project['id']}/threats/generate")

    assert generated.status_code == 201
    assert generated.json()["model"] == "openai/gpt-5.4-mini"
    assert generated.json()["threats"][0]["review_status"] == "unreviewed"
    with first.app.state.database.connect() as connection:
        runs = connection.execute(
            "SELECT task, status, error_code, usage_json FROM model_runs ORDER BY created_at"
        ).fetchall()
    assert {row["task"] for row in runs} == {
        "threat_enumerate", "threat_gap_check", "technique_map", "mitigate_and_review"
    }
    assert all(row["status"] == "succeeded" for row in runs)
    assert all(row["error_code"] is None for row in runs)
    assert all(row["usage_json"] == "{}" for row in runs)
    threat_set_id = generated.json()["threat_set_id"]
    first.close()

    reopened = client_for(tmp_path, ApiProvider())
    listed = reopened.get(f"/api/projects/{project['id']}/threats")
    fetched = reopened.get(f"/api/projects/{project['id']}/threats/{threat_set_id}")
    assert listed.status_code == 200
    assert [item["threat_set_id"] for item in listed.json()] == [threat_set_id]
    assert fetched.status_code == 200
    assert fetched.json()["threats"][0]["title"] == "Spoofed caller"


def test_stale_is_computed_from_current_dfd_version(tmp_path):
    client = client_for(tmp_path, ApiProvider())
    project, original = configured_project(client)
    generated = client.post(f"/api/projects/{project['id']}/threats/generate").json()
    changed = deepcopy(original)
    changed["dfd_version"] = 2
    changed["status"] = "draft"
    changed.pop("approved_at")
    client.app.state.database.save_dfd(
        project["id"], changed, {"positions": {}}, "2026-11-30T11:00:00+00:00"
    )

    fetched = client.get(
        f"/api/projects/{project['id']}/threats/{generated['threat_set_id']}"
    )
    assert fetched.status_code == 200
    assert fetched.json()["stale"] is True

    second = deepcopy(generated)
    second["threat_set_id"] = "late-publication"
    with pytest.raises(DfdPublicationConflict, match="changed during generation"):
        client.app.state.database.save_threat_set(
            second,
            expected_approved_at=original["approved_at"],
        )
