from copy import deepcopy
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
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
                }]
            }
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

    def expand_one_hop(self, seed_logical_ids, relationship_types, limit):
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


def client_for(tmp_path: Path, provider=None):
    settings = Settings(
        database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads",
        provider_retry_delay_seconds=0,
    )
    return TestClient(create_app(settings, provider=provider, graph=ApiGraph()))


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
        "threat_enumerate", "technique_map", "mitigate_and_review"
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
