from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient
from docx import Document
from pypdf import PdfWriter

from app.config import Settings
from app.documents import DocumentExtraction, ExtractedAsset, extract_document
from app.main import create_app


def client_for(tmp_path: Path, provider=None, document_extractor=None) -> TestClient:
    settings = Settings(
        database_path=tmp_path / "app.sqlite3",
        upload_dir=tmp_path / "uploads",
        max_upload_bytes=10 * 1024 * 1024,
        max_extracted_chars=200_000,
        provider_retry_delay_seconds=0,
    )
    return TestClient(
        create_app(settings, provider=provider, document_extractor=document_extractor)
    )


def fake_docling_extractor(document_type, content, max_chars, **kwargs):
    if document_type in {"pdf", "docx"}:
        assets = (
            [
                ExtractedAsset(
                    kind="picture",
                    page_number=1,
                    media_type="image/png",
                    data=b"\x89PNG\r\n\x1a\nextracted-picture",
                    include_in_model=True,
                )
            ]
            if document_type == "pdf"
            else []
        )
        return DocumentExtraction(text="# Architecture\n\nClient calls API", assets=assets)
    return extract_document(document_type, content, max_chars, **kwargs)


def create_project(client: TestClient, name: str = "Example") -> dict:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201
    return response.json()


def test_project_persists_across_app_instances(tmp_path: Path) -> None:
    first = client_for(tmp_path)
    project = create_project(first)
    first.close()

    second = client_for(tmp_path)
    response = second.get(f"/api/projects/{project['id']}")
    assert response.status_code == 200
    assert response.json()["name"] == "Example"


def test_text_upload_extracts_and_uses_generated_storage_name(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    project = create_project(client)
    response = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("architecture.txt", b"Browser -> API", "text/plain")},
    )
    assert response.status_code == 201
    document = response.json()
    assert document["extraction_status"] == "extracted"
    assert document["text_excerpt"] == "Browser -> API"
    stored = list((tmp_path / "uploads" / project["id"]).iterdir())
    assert len(stored) == 1
    assert stored[0].name != "architecture.txt"


def test_pdf_and_docx_upload_through_api(tmp_path: Path) -> None:
    client = client_for(tmp_path, document_extractor=fake_docling_extractor)
    project = create_project(client)

    pdf_writer = PdfWriter()
    pdf_writer.add_blank_page(width=100, height=100)
    pdf_buffer = BytesIO()
    pdf_writer.write(pdf_buffer)

    word_document = Document()
    word_document.add_paragraph("Mobile client calls API")
    docx_buffer = BytesIO()
    word_document.save(docx_buffer)

    for filename, content, media_type in (
        ("design.pdf", pdf_buffer.getvalue(), "application/pdf"),
        (
            "design.docx",
            docx_buffer.getvalue(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
    ):
        response = client.post(
            f"/api/projects/{project['id']}/documents",
            files={"file": (filename, content, media_type)},
        )
        assert response.status_code == 201
        assert response.json()["extraction_status"] == "extracted"
        if filename.endswith(".pdf"):
            assert response.json()["extracted_assets"][0]["kind"] == "picture"
            assert "stored_filename" not in response.json()["extracted_assets"][0]
            asset = client.get(
                f"/api/projects/{project['id']}/documents/{response.json()['id']}/assets/0"
            )
            assert asset.status_code == 200
            assert asset.headers["content-type"].startswith("image/png")


def test_images_are_stored_for_later_multimodal_processing(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    project = create_project(client)
    for filename, content, media_type in (
        ("architecture.png", b"\x89PNG\r\n\x1a\nplaceholder", "image/png"),
        ("architecture.jpg", b"\xff\xd8\xff\xe0placeholder", "image/jpeg"),
    ):
        response = client.post(
            f"/api/projects/{project['id']}/documents",
            files={"file": (filename, content, media_type)},
        )
        assert response.status_code == 201
        document = response.json()
        assert document["extraction_status"] == "pending_vision"
        preview = client.get(
            f"/api/projects/{project['id']}/documents/{document['id']}/file"
        )
        assert preview.status_code == 200
        assert preview.headers["content-type"].startswith(media_type)
        assert preview.content == content


def test_mismatched_signature_and_binary_text_are_rejected(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    project = create_project(client)
    disguised = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("fake.pdf", b"not a pdf", "application/pdf")},
    )
    assert disguised.status_code == 415

    wrong_declared_type = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("image.png", b"\x89PNG\r\n\x1a\nplaceholder", "image/jpeg")},
    )
    assert wrong_declared_type.status_code == 415

    binary = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("bad.txt", b"hello\x00world", "text/plain")},
    )
    assert binary.status_code == 415


def test_unsupported_and_oversized_files_are_rejected(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    project = create_project(client)
    unsupported = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("payload.exe", b"MZ", "application/octet-stream")},
    )
    assert unsupported.status_code == 415

    oversized = client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("large.txt", b"x" * (10 * 1024 * 1024 + 1), "text/plain")},
    )
    assert oversized.status_code == 413


def test_delete_project_removes_records_and_files(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    project = create_project(client)
    client.post(
        f"/api/projects/{project['id']}/documents",
        files={"file": ("architecture.md", b"# Design", "text/markdown")},
    )
    project_dir = tmp_path / "uploads" / project["id"]
    assert project_dir.exists()

    response = client.delete(f"/api/projects/{project['id']}")
    assert response.status_code == 204
    assert not project_dir.exists()
    assert client.get(f"/api/projects/{project['id']}").status_code == 404


def test_built_frontend_is_served_from_loopback_app(tmp_path: Path) -> None:
    client = client_for(tmp_path)
    response = client.get("/")
    assert response.status_code == 200
    assert "Threat Modeling Workspace" in response.text
