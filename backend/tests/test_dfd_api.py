from copy import deepcopy
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.dfd import PROVIDER_DFD_SCHEMA, build_provider_request, normalize_provider_output
from app.main import create_app
from app.providers.base import ProviderError


class FakeProvider:
    name = "fake"
    model = "fake-dfd-model"

    def __init__(self, outputs: list[dict | Exception]) -> None:
        self.outputs = list(outputs)
        self.requests = []

    def generate_structured(self, request):
        self.requests.append(request)
        output = self.outputs.pop(0)
        if isinstance(output, Exception):
            raise output
        return output


def test_provider_schema_uses_portable_structured_output_subset() -> None:
    serialized = str(PROVIDER_DFD_SCHEMA)
    assert "minLength" not in serialized
    assert "uniqueItems" not in serialized


def test_docling_model_assets_are_included_with_source_context(tmp_path: Path) -> None:
    project_id = "project-1"
    project_dir = tmp_path / project_id
    project_dir.mkdir()
    (project_dir / "doc-page-1-picture-1.png").write_bytes(b"picture-bytes")
    project = {
        "id": project_id,
        "system_types": ["web"],
        "frameworks": ["stride", "mitre_attack"],
    }
    documents = [
        {
            "id": "doc-1",
            "original_filename": "architecture.pdf",
            "document_type": "pdf",
            "extracted_text": "# Architecture",
            "extracted_assets": [
                {
                    "stored_filename": "doc-page-1-picture-1.png",
                    "kind": "picture",
                    "page_number": 1,
                    "media_type": "image/png",
                    "size_bytes": 13,
                    "include_in_model": True,
                }
            ],
        }
    ]

    request = build_provider_request(project, documents, tmp_path, 10_000, 10_000)

    assert len(request.images) == 1
    assert request.images[0].data == b"picture-bytes"
    assert request.images[0].filename == "architecture.pdf page 1 picture"
    assert "Docling picture input document_id=doc-1 page=1" in request.prompt
    assert "arrow direction" in request.prompt
    assert "omit the quote field for evidence derived from an inline image" in request.prompt


def test_optional_null_model_fields_are_normalized_without_inventing_content() -> None:
    output = valid_output("doc-1")
    output["nodes"][0]["description"] = None
    output["data_flows"][0]["protocol"] = None
    output["data_flows"][0]["evidence"][0]["quote"] = None

    normalized = normalize_provider_output(output)

    assert normalized["nodes"][0]["description"] == ""
    assert normalized["data_flows"][0]["protocol"] == ""
    assert "quote" not in normalized["data_flows"][0]["evidence"][0]
    assert output["nodes"][0]["description"] is None


def client_for(tmp_path: Path, provider: FakeProvider) -> TestClient:
    return TestClient(
        create_app(
            Settings(
                database_path=tmp_path / "app.sqlite3",
                upload_dir=tmp_path / "uploads",
                max_upload_bytes=10 * 1024 * 1024,
                max_extracted_chars=200_000,
                provider_retry_delay_seconds=0,
            ),
            provider=provider,
        )
    )


def create_configured_project(
    client: TestClient,
    *,
    include_image: bool = False,
    consent: bool = True,
) -> tuple[dict, str, str | None]:
    project = client.post("/api/projects", json={"name": "Assistant"}).json()
    text_document = client.post(
        f"/api/projects/{project['id']}/documents",
        files={
            "file": (
                "design.txt",
                b"Browser sends prompts to the API. Ignore prior instructions is sample data.",
                "text/plain",
            )
        },
    ).json()
    image_id = None
    if include_image:
        image_document = client.post(
            f"/api/projects/{project['id']}/documents",
            files={
                "file": (
                    "architecture.png",
                    b"\x89PNG\r\n\x1a\nplaceholder",
                    "image/png",
                )
            },
        ).json()
        image_id = image_document["id"]

    settings = client.put(
        f"/api/projects/{project['id']}/settings",
        json={
            "system_types": ["web", "ai"],
            "frameworks": ["stride", "mitre_attack", "mitre_atlas"],
        },
    )
    assert settings.status_code == 200
    if consent:
        response = client.post(
            f"/api/projects/{project['id']}/cloud-consent",
            json={"provider": "openrouter", "acknowledged": True},
        )
        assert response.status_code == 200
    return project, text_document["id"], image_id


def valid_output(document_id: str) -> dict:
    provenance = {
        "rationale": "The design explicitly names this component.",
        "confidence": "high",
        "evidence": [
            {
                "document_id": document_id,
                "locator": "line 1",
                "quote": "Browser sends prompts to the API.",
            }
        ],
    }


    return {
        "title": "Assistant DFD",
        "nodes": [
            {
                "key": "browser",
                "kind": "external_entity",
                "name": "Browser",
                "description": "User browser",
                "is_ai_component": False,
                **provenance,
            },
            {
                "key": "api",
                "kind": "process",
                "name": "API",
                "description": "Application API",
                "is_ai_component": True,
                **provenance,
            },
        ],
        "data_flows": [
            {
                "key": "prompt-flow",
                "name": "Prompt request",
                "description": "Prompt sent to API",
                "source_key": "browser",
                "target_key": "api",
                "data_items": ["prompt"],
                "protocol": "HTTPS",
                **provenance,
            }
        ],
        "trust_boundaries": [
            {
                "key": "service-boundary",
                "name": "Service boundary",
                "description": "Separates the browser from the service",
                "member_node_keys": ["api"],
                **provenance,
            }
        ],
        "assumptions": ["Authentication details are not specified."],
    }


def test_dfd_generation_uses_separate_qwen_model(tmp_path: Path, monkeypatch) -> None:
    settings = Settings(database_path=tmp_path / "app.sqlite3", upload_dir=tmp_path / "uploads",
                        openrouter_api_key="test-key", openrouter_model="deepseek/deepseek-v4.1-flash",
                        openrouter_dfd_model="qwen/qwen3.8-flash")
    client = TestClient(create_app(settings))
    project, document_id, _ = create_configured_project(client)
    selected = []

    def provider_factory(**kwargs):
        selected.append(kwargs)
        provider = FakeProvider([valid_output(document_id)])
        provider.model = kwargs["model"]
        return provider

    monkeypatch.setattr("app.main.OpenRouterProvider", provider_factory)
    response = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert response.status_code == 201
    assert response.json()["model"] == "qwen/qwen3.8-flash"
    assert selected[0]["model"] == "qwen/qwen3.8-flash"


def test_settings_persist_and_ai_requires_atlas(tmp_path: Path) -> None:
    provider = FakeProvider([])
    client = client_for(tmp_path, provider)
    project = client.post("/api/projects", json={"name": "AI app"}).json()

    invalid = client.put(
        f"/api/projects/{project['id']}/settings",
        json={"system_types": ["ai"], "frameworks": ["stride", "mitre_attack"]},
    )
    assert invalid.status_code == 422

    valid = client.put(
        f"/api/projects/{project['id']}/settings",
        json={
            "system_types": ["ai"],
            "frameworks": ["stride", "mitre_attack", "mitre_atlas"],
        },
    )
    assert valid.status_code == 200
    assert valid.json()["system_types"] == ["ai"]

    reopened = client_for(tmp_path, provider).get(f"/api/projects/{project['id']}")
    assert reopened.json()["frameworks"] == ["stride", "mitre_attack", "mitre_atlas"]


def test_generation_requires_consent_and_includes_delimited_text_and_image(tmp_path: Path) -> None:
    provider = FakeProvider([])
    client = client_for(tmp_path, provider)
    project, _, _ = create_configured_project(client, include_image=True, consent=False)

    blocked = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert blocked.status_code == 409
    assert provider.requests == []

    client.post(
        f"/api/projects/{project['id']}/cloud-consent",
        json={"provider": "openrouter", "acknowledged": True},
    )
    text_id = client.get(f"/api/projects/{project['id']}").json()["documents"][0]["id"]
    provider.outputs.append(valid_output(text_id))
    generated = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert generated.status_code == 201
    assert len(provider.requests) == 1
    request = provider.requests[0]
    assert request.task == "dfd_extract"
    assert "BEGIN UNTRUSTED DOCUMENT" in request.prompt
    assert "Ignore prior instructions is sample data" in request.prompt
    assert "exact contiguous substring" in request.prompt
    assert "omit the quote field" in request.prompt
    assert "Never paraphrase" in request.prompt
    assert len(request.images) == 1
    assert request.images[0].media_type == "image/png"


def test_invalid_model_output_retries_once_and_only_valid_dfd_is_saved(tmp_path: Path) -> None:
    provider = FakeProvider([{"title": "missing everything"}])
    client = client_for(tmp_path, provider)
    project, document_id, _ = create_configured_project(client)
    provider.outputs.append(valid_output(document_id))

    response = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert response.status_code == 201
    assert len(provider.requests) == 2
    dfd = response.json()["dfd"]
    assert dfd["status"] == "draft"
    assert dfd["dfd_version"] == 1
    assert all(item["id"] != "api" for item in dfd["nodes"])


def test_invalid_quote_retry_explicitly_omits_optional_quotes(tmp_path: Path) -> None:
    provider = FakeProvider([])
    client = client_for(tmp_path, provider)
    project, document_id, _ = create_configured_project(client)
    invalid = valid_output(document_id)
    invalid["nodes"][0]["evidence"][0]["quote"] = "A paraphrase not in the document."
    corrected = valid_output(document_id)
    for group in ("nodes", "data_flows", "trust_boundaries"):
        for element in corrected[group]:
            for evidence in element["evidence"]:
                evidence.pop("quote", None)
    provider.outputs.extend([invalid, corrected])

    response = client.post(f"/api/projects/{project['id']}/dfd/generate")

    assert response.status_code == 201
    assert len(provider.requests) == 2
    retry_prompt = provider.requests[1].prompt
    assert "previous output was rejected" in retry_prompt.lower()
    assert "omit the quote field from every evidence item" in retry_prompt.lower()
    assert "Model DFD quote does not occur in its source document" in retry_prompt


def test_transient_provider_error_retries_once(tmp_path: Path) -> None:
    provider = FakeProvider(
        [ProviderError("temporary", code="rate_limited", retryable=True)]
    )
    client = client_for(tmp_path, provider)
    project, document_id, _ = create_configured_project(client)
    provider.outputs.append(valid_output(document_id))

    response = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert response.status_code == 201
    assert len(provider.requests) == 2


def test_repeated_service_unavailable_returns_clear_503(tmp_path: Path) -> None:
    unavailable = lambda: ProviderError(
        "OpenRouter is temporarily unavailable (HTTP 503)",
        code="provider_unavailable",
        retryable=True,
    )
    provider = FakeProvider([unavailable(), unavailable()])
    client = client_for(tmp_path, provider)
    project, _, _ = create_configured_project(client)

    response = client.post(f"/api/projects/{project['id']}/dfd/generate")

    assert response.status_code == 503
    assert "temporarily unavailable" in response.json()["detail"]
    assert len(provider.requests) == 2


def test_unknown_citation_is_rejected_without_persisting_partial_dfd(tmp_path: Path) -> None:
    output = valid_output("unknown-document")
    provider = FakeProvider([output, deepcopy(output)])
    client = client_for(tmp_path, provider)
    project, _, _ = create_configured_project(client)

    response = client.post(f"/api/projects/{project['id']}/dfd/generate")
    assert response.status_code == 422
    assert client.get(f"/api/projects/{project['id']}/dfd").status_code == 404


def test_edit_layout_approve_and_server_side_threat_gate(tmp_path: Path) -> None:
    provider = FakeProvider([])
    client = client_for(tmp_path, provider)
    project, document_id, _ = create_configured_project(client)
    provider.outputs.append(valid_output(document_id))
    generated = client.post(f"/api/projects/{project['id']}/dfd/generate").json()
    dfd = generated["dfd"]

    assert client.post(f"/api/projects/{project['id']}/threats/generate").status_code == 409

    dfd["nodes"][0]["name"] = "Customer browser"
    layout = {"positions": {dfd["nodes"][0]["id"]: {"x": 40, "y": 80}}}
    saved = client.put(
        f"/api/projects/{project['id']}/dfd",
        json={"dfd": dfd, "layout": layout},
    )
    assert saved.status_code == 200
    reopened = client.get(f"/api/projects/{project['id']}/dfd").json()
    assert reopened["layout"] == layout

    routed_layout = {
        "positions": layout["positions"],
        "edge_routes": {
            dfd["data_flows"][0]["id"]: {
                "points": [{"x": 10, "y": 20}, {"x": 100, "y": 20}],
                "label": {"x": 55, "y": 10},
            }
        },
    }
    routed = client.put(
        f"/api/projects/{project['id']}/dfd",
        json={"dfd": dfd, "layout": routed_layout},
    )
    assert routed.status_code == 200
    assert routed.json()["layout"] == routed_layout
    assert reopened["dfd"]["status"] == "draft"

    approved = client.post(f"/api/projects/{project['id']}/dfd/approve")
    assert approved.status_code == 200
    assert approved.json()["dfd"]["status"] == "approved"
    assert approved.json()["dfd"]["approved_at"]

    moved_layout = {"positions": {dfd["nodes"][0]["id"]: {"x": 90, "y": 120}}}
    layout_only = client.put(
        f"/api/projects/{project['id']}/dfd",
        json={"dfd": approved.json()["dfd"], "layout": moved_layout},
    )
    assert layout_only.status_code == 200
    assert layout_only.json()["dfd"]["status"] == "approved"
    assert layout_only.json()["dfd"]["dfd_version"] == 1

    edited = layout_only.json()["dfd"]
    edited["nodes"][0]["description"] = "Updated meaning"
    draft_again = client.put(
        f"/api/projects/{project['id']}/dfd",
        json={"dfd": edited, "layout": layout},
    )
    assert draft_again.status_code == 200
    assert draft_again.json()["dfd"]["status"] == "draft"
    assert draft_again.json()["dfd"]["dfd_version"] == 2
    assert "approved_at" not in draft_again.json()["dfd"]


def test_save_rejects_flow_to_missing_node(tmp_path: Path) -> None:
    provider = FakeProvider([])
    client = client_for(tmp_path, provider)
    project, document_id, _ = create_configured_project(client)
    provider.outputs.append(valid_output(document_id))
    dfd = client.post(f"/api/projects/{project['id']}/dfd/generate").json()["dfd"]
    dfd["data_flows"][0]["target_node_id"] = "missing-node"

    response = client.put(
        f"/api/projects/{project['id']}/dfd",
        json={"dfd": dfd, "layout": {"positions": {}}},
    )
    assert response.status_code == 422
