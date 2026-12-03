from copy import deepcopy

from test_threat_api import ApiProvider, client_for, configured_project

from app.change import diff_dfd_targets
from app.providers.base import ProviderError


def test_element_diff_tracks_fields_ai_classification_and_global_uncertainty():
    old = {
        "dfd_id": "d1", "title": "System", "system_types": ["web"],
        "source_documents": [], "assumptions": [],
        "nodes": [
            {"id": "p1", "kind": "process", "name": "API", "description": "Old", "is_ai_component": False},
            {"id": "p2", "kind": "process", "name": "Worker", "description": "Stable", "is_ai_component": False},
        ],
        "data_flows": [{"id": "f1", "name": "Call", "description": "Request", "source_node_id": "p1", "target_node_id": "p2"}],
        "trust_boundaries": [{"id": "b1", "name": "Boundary", "description": "Zone", "member_node_ids": ["p1"]}],
    }
    new = deepcopy(old)
    new["nodes"][0]["is_ai_component"] = True
    diff = diff_dfd_targets(old, new)
    assert diff.changed == {"p1", "f1", "b1"}
    assert diff.unchanged == {"p2"}
    assert diff.removed == set()
    assert diff.full_reason is None
    new["assumptions"] = ["New global context"]
    assert diff_dfd_targets(old, new).full_reason is not None


def test_post_approval_save_requires_choice_and_keep_survives_reopen(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, original = configured_project(client)
    generated = client.post(f"/api/projects/{project['id']}/threats/generate")
    assert generated.status_code == 201
    provider_calls = len(provider.requests)
    changed = deepcopy(original)
    changed["nodes"][0]["description"] = "Changed API"
    base = f"/api/projects/{project['id']}"
    without_choice = client.put(base + "/dfd", json={"dfd": changed, "layout": {"positions": {}}})
    assert without_choice.status_code == 409
    assert client.get(base + "/dfd").json()["dfd"]["status"] == "approved"
    saved = client.put(base + "/dfd", json={
        "dfd": changed, "layout": {"positions": {}}, "change_strategy": "keep_existing",
    })
    assert saved.status_code == 200
    assert saved.json()["dfd"]["status"] == "draft"
    assert saved.json()["dfd"]["dfd_version"] == 2
    pending = client.get(base + "/dfd/change").json()
    assert pending["strategy"] == "keep_existing"
    assert pending["source_threat_set_id"] == generated.json()["threat_set_id"]
    client.close()

    reopened = client_for(tmp_path, ApiProvider())
    assert reopened.get(base + "/dfd/change").json()["strategy"] == "keep_existing"
    approved = reopened.post(base + "/dfd/approve")
    assert approved.status_code == 200
    assert reopened.get(base + "/threats").json()[0]["stale"] is True
    assert reopened.get(base + "/dfd/change").json()["status"] == "completed"
    assert len(provider.requests) == provider_calls
    next_edit = deepcopy(approved.json()["dfd"])
    next_edit["nodes"][0]["description"] = "Changed again"
    assert reopened.put(base + "/dfd", json={"dfd": next_edit, "layout": {"positions": {}}}).status_code == 409


def test_replacement_generation_requires_choice_before_provider_call(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, _ = configured_project(client)
    assert client.post(f"/api/projects/{project['id']}/threats/generate").status_code == 201
    before = len(provider.requests)
    blocked = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert blocked.status_code == 409
    assert len(provider.requests) == before


def test_regenerate_all_keeps_old_set_and_publishes_after_reapproval(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    base = f"/api/projects/{project['id']}"
    first = client.post(base + "/threats/generate").json()
    changed = deepcopy(old)
    changed["nodes"][0]["description"] = "Changed API"
    saved = client.put(base + "/dfd", json={"dfd": changed, "layout": {"positions": {}}, "change_strategy": "regenerate_all"})
    assert saved.status_code == 200
    assert client.post(base + "/threats/apply-dfd-change").status_code == 409
    assert client.post(base + "/dfd/approve").status_code == 200
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 201
    assert result.json()["dfd_version"] == 2
    assert result.json()["threats"][0]["review_status"] == "unreviewed"
    sets = client.get(base + "/threats").json()
    assert len(sets) == 2
    assert next(item for item in sets if item["threat_set_id"] == first["threat_set_id"])["stale"] is True


def test_update_affected_retains_reviewed_unchanged_threats(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    old["nodes"].append({**deepcopy(old["nodes"][0]), "id": "p2", "name": "Worker", "description": "Stable"})
    client.app.state.database.save_dfd(project["id"], old, {"positions": {}}, "2026-12-03T00:00:00Z")
    base = f"/api/projects/{project['id']}"
    first = client.post(base + "/threats/generate").json()
    retained = deepcopy(first["threats"][0])
    retained.update({"threat_id": "retained-p2", "target_id": "p2", "title": "Worker threat", "review_status": "accepted", "review_notes": "Reviewed"})
    first["threats"].append(retained)
    client.app.state.database.replace_threat_set(first)
    changed = deepcopy(old)
    changed["nodes"][0]["description"] = "Changed API"
    assert client.put(base + "/dfd", json={"dfd": changed, "layout": {"positions": {}}, "change_strategy": "update_affected"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 201
    by_target = {item["target_id"]: item for item in result.json()["threats"]}
    assert by_target["p1"]["origin"] == "generated"
    assert by_target["p2"]["origin"] == "retained"
    assert by_target["p2"]["review_status"] == "accepted"
    assert by_target["p2"]["review_notes"] == "Reviewed"
    assert client.get(base + "/dfd/change").json()["status"] == "completed"


def test_removed_only_update_retains_without_model_call(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    old["nodes"].append({**deepcopy(old["nodes"][0]), "id": "p2", "name": "Worker"})
    client.app.state.database.save_dfd(project["id"], old, {"positions": {}}, "2026-12-03T00:00:00Z")
    base = f"/api/projects/{project['id']}"
    source = client.post(base + "/threats/generate").json()
    removed = deepcopy(source["threats"][0])
    removed.update({"threat_id": "removed-p2", "target_id": "p2"})
    source["threats"].append(removed)
    client.app.state.database.replace_threat_set(source)
    current = deepcopy(old)
    current["nodes"] = [item for item in current["nodes"] if item["id"] != "p2"]
    assert client.put(base + "/dfd", json={"dfd": current, "layout": {"positions": {}}, "change_strategy": "update_affected"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    before = len(provider.requests)
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 201
    assert len(provider.requests) == before
    assert [item["target_id"] for item in result.json()["threats"]] == ["p1"]
    assert result.json()["threats"][0]["origin"] == "retained"


def test_scoped_generation_rejects_a_target_outside_the_diff(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    base = f"/api/projects/{project['id']}"
    assert client.post(base + "/threats/generate").status_code == 201
    current = deepcopy(old)
    current["nodes"].append({**deepcopy(old["nodes"][0]), "id": "p2", "name": "New worker"})
    assert client.put(base + "/dfd", json={"dfd": current, "layout": {"positions": {}}, "change_strategy": "update_affected"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    # The fake provider still proposes p1; the allowed affected target is p2.
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 422
    assert len(client.get(base + "/threats").json()) == 1
    assert client.get(base + "/dfd/change").json()["status"] == "pending"


def test_failed_regeneration_preserves_old_set_and_pending_choice(tmp_path):
    class FailingProvider(ApiProvider):
        fail = False

        def generate_structured(self, request):
            if self.fail:
                raise ProviderError("unavailable", code="provider_unavailable", retryable=True)
            return super().generate_structured(request)

    provider = FailingProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    base = f"/api/projects/{project['id']}"
    source = client.post(base + "/threats/generate").json()
    current = deepcopy(old)
    current["nodes"][0]["description"] = "Changed"
    assert client.put(base + "/dfd", json={"dfd": current, "layout": {"positions": {}}, "change_strategy": "regenerate_all"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    provider.fail = True
    assert client.post(base + "/threats/apply-dfd-change").status_code == 502
    sets = client.get(base + "/threats").json()
    assert len(sets) == 1 and sets[0]["threat_set_id"] == source["threat_set_id"]
    assert sets[0]["stale"] is True
    assert client.get(base + "/dfd/change").json()["status"] == "pending"


def test_fallback_model_mismatch_regenerates_whole_set(tmp_path):
    class Primary(ApiProvider):
        fail = False

        def generate_structured(self, request):
            if self.fail:
                raise ProviderError("temporary", code="provider_unavailable", retryable=True)
            return super().generate_structured(request)

    primary = Primary()
    fallback = ApiProvider()
    fallback.model = "deepseek/test"
    client = client_for(tmp_path, primary)
    client.app.state.fallback_provider = fallback
    project, old = configured_project(client)
    old["nodes"].append({**deepcopy(old["nodes"][0]), "id": "p2", "name": "Worker"})
    client.app.state.database.save_dfd(project["id"], old, {"positions": {}}, "2026-12-03T00:00:00Z")
    base = f"/api/projects/{project['id']}"
    source = client.post(base + "/threats/generate").json()
    retained = deepcopy(source["threats"][0])
    retained.update({"threat_id": "old-p2", "target_id": "p2"})
    source["threats"].append(retained)
    client.app.state.database.replace_threat_set(source)
    current = deepcopy(old)
    current["nodes"][0]["description"] = "Changed"
    assert client.put(base + "/dfd", json={"dfd": current, "layout": {"positions": {}}, "change_strategy": "update_affected"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    primary.fail = True
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 201
    assert result.json()["model"] == "deepseek/test"
    assert all(item["origin"] == "generated" for item in result.json()["threats"])
    assert all(item["target_id"] != "p2" for item in result.json()["threats"])


def test_global_context_change_uses_full_generation_for_update_affected(tmp_path):
    provider = ApiProvider()
    client = client_for(tmp_path, provider)
    project, old = configured_project(client)
    base = f"/api/projects/{project['id']}"
    assert client.post(base + "/threats/generate").status_code == 201
    current = deepcopy(old)
    current["assumptions"] = ["New assumption about public access"]
    assert client.put(base + "/dfd", json={"dfd": current, "layout": {"positions": {}}, "change_strategy": "update_affected"}).status_code == 200
    assert client.post(base + "/dfd/approve").status_code == 200
    assert client.get(base + "/dfd/change").json()["full_reason"] == "Project-wide DFD context changed"
    result = client.post(base + "/threats/apply-dfd-change")
    assert result.status_code == 201
    assert result.json()["threats"][0]["origin"] == "generated"
