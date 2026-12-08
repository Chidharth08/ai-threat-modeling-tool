"""The supplied web reference DFD becomes an approved app DFD without model extraction."""

import json
from copy import deepcopy
from pathlib import Path

from app.dfd import validate_authoritative_dfd
from app.config import Settings
from app.main import create_app
from fastapi.testclient import TestClient
from utils.golden_web_import import convert_golden_web_dfd, prepare_web_project, build_target_map, main


GOLDEN = Path(__file__).resolve().parents[2] / "evaluation" / "golden_dataset" / "systems" / "web_ephemeral_browser" / "golden.json"


def test_web_golden_conversion_preserves_target_ids_and_validates():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    original = deepcopy(golden)
    dfd = convert_golden_web_dfd(golden, project_id="project-1")
    validate_authoritative_dfd(dfd, [])
    assert dfd["status"] == "approved"
    assert dfd["approved_at"]
    assert dfd["source_documents"] == []
    assert dfd["system_types"] == ["web"]
    assert {node["id"] for node in dfd["nodes"]} == {
        item["id"] for key in ("actors", "components", "data_stores") for item in golden["dfd"][key]
    }
    assert {flow["id"] for flow in dfd["data_flows"]} == {item["id"] for item in golden["dfd"]["data_flows"]}
    assert len(dfd["trust_boundaries"]) == 5
    assert any("user-endpoint" in b["description"] and "control-plane" in b["description"]
               for b in dfd["trust_boundaries"])
    assert golden == original


def test_web_golden_conversion_uses_user_import_provenance():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    dfd = convert_golden_web_dfd(golden, project_id="project-1")
    assert all(item["provenance"]["origin"] == "user_added" and not item["provenance"]["evidence"]
               for item in [*dfd["nodes"], *dfd["data_flows"], *dfd["trust_boundaries"]])


def test_prepare_web_project_imports_approved_golden_without_document_upload(tmp_path):
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    settings = Settings(database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads")
    client = TestClient(create_app(settings))
    project, dfd = prepare_web_project(client, golden)
    assert project["system_types"] == ["web"]
    assert project["frameworks"] == ["stride", "mitre_attack"]
    assert project["documents"] == []
    assert dfd["status"] == "approved"
    assert dfd["approved_at"]
    assert client.get(f"/api/projects/{project['id']}/dfd").json()["dfd"]["dfd_id"] == dfd["dfd_id"]


def test_resume_uses_saved_approved_project_without_creating_another(tmp_path, monkeypatch):
    artifact_dir = tmp_path / "artifacts"
    settings = Settings(database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads")
    monkeypatch.setattr("utils.golden_web_import.Settings", lambda: settings)
    assert main(["--prepare-only", "--artifact-dir", str(artifact_dir)]) == 0
    before = json.loads((artifact_dir / "project.json").read_text())
    assert main(["--prepare-only", "--resume", "--artifact-dir", str(artifact_dir)]) == 0
    after = json.loads((artifact_dir / "project.json").read_text())
    assert after == before
    assert len(TestClient(create_app(settings)).get("/api/projects").json()) == 1


def test_target_alignment_includes_flow_endpoints_and_zone_members():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    dfd = convert_golden_web_dfd(golden, project_id="project-1")
    threats = [
        {"target_id": "api-gateway"},
        {"target_id": "user-to-api"},
        {"target_id": "zone-container-runtime"},
    ]
    mapping = build_target_map(threats, dfd, golden)
    assert mapping["api-gateway"] == ["api-gateway"]
    assert mapping["user-to-api"] == ["api-gateway"]
    assert "browser-instance" in mapping["zone-container-runtime"]


def test_target_alignment_maps_unlabelled_nodes_to_their_flow_neighbors():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    dfd = convert_golden_web_dfd(golden, project_id="project-1")
    threats = [{"target_id": "end-user"}, {"target_id": "user-credential-store"},
               {"target_id": "audit-log-store"}, {"target_id": "zone-user-endpoint"}]
    mapping = build_target_map(threats, dfd, golden)
    # No golden threat names these nodes; they align with the labelled components they exchange flows with.
    assert mapping["end-user"] == ["api-gateway", "stream-proxy"]
    assert mapping["user-credential-store"] == ["auth-service"]
    assert mapping["audit-log-store"] == []
    assert mapping["zone-user-endpoint"] == ["api-gateway", "stream-proxy"]
