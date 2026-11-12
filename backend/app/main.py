from datetime import datetime, timezone
from pathlib import Path
from shutil import rmtree
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Settings
from .db import Database
from .documents import (
    DocumentExtractionError,
    UnsupportedDocument,
    extract_document,
    identify_document,
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


def document_view(document: dict) -> dict:
    result = {key: value for key, value in document.items() if key not in {"stored_filename", "extracted_text"}}
    result["text_excerpt"] = document["extracted_text"][:1_000]
    result["preview_available"] = document["document_type"] in {"png", "jpeg"}
    return result


def project_view(project: dict) -> dict:
    result = dict(project)
    result["documents"] = [document_view(document) for document in result.get("documents", [])]
    return result


def create_app(settings: Settings | None = None) -> FastAPI:
    active_settings = settings or Settings()
    active_settings.prepare()
    database = Database(active_settings.database_path)
    database.initialize()

    app = FastAPI(title="AI Threat Modeling PoC", version="0.1.0")
    app.state.settings = active_settings
    app.state.database = database

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/projects")
    def list_projects() -> list[dict]:
        return database.list_projects()

    @app.post("/api/projects", status_code=status.HTTP_201_CREATED)
    def create_project(payload: ProjectCreate) -> dict:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Project name is required")
        project = database.create_project(str(uuid4()), name, now_iso())
        return project_view(project)

    @app.get("/api/projects/{project_id}")
    def get_project(project_id: str) -> dict:
        project = database.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return project_view(project)

    @app.delete("/api/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_project(project_id: str) -> Response:
        if database.get_project(project_id) is None:
            raise HTTPException(status_code=404, detail="Project not found")
        database.delete_project(project_id)
        project_dir = (active_settings.upload_dir / project_id).resolve()
        upload_root = active_settings.upload_dir.resolve()
        if project_dir.parent == upload_root and project_dir.exists():
            rmtree(project_dir)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post(
        "/api/projects/{project_id}/documents",
        status_code=status.HTTP_201_CREATED,
    )
    async def upload_document(project_id: str, file: UploadFile = File(...)) -> dict:
        if database.get_project(project_id) is None:
            raise HTTPException(status_code=404, detail="Project not found")
        filename = Path(file.filename or "").name
        if not filename:
            raise HTTPException(status_code=422, detail="Filename is required")
        content = await file.read(active_settings.max_upload_bytes + 1)
        await file.close()
        if len(content) > active_settings.max_upload_bytes:
            raise HTTPException(status_code=413, detail="File exceeds 10 MiB limit")
        if not content:
            raise HTTPException(status_code=422, detail="Empty files are not supported")
        try:
            document_type, media_type = identify_document(
                filename, content, file.content_type
            )
            extracted_text = extract_document(
                document_type, content, active_settings.max_extracted_chars
            )
        except UnsupportedDocument as error:
            raise HTTPException(status_code=415, detail=str(error)) from error
        except DocumentExtractionError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

        document_id = str(uuid4())
        suffix = Path(filename).suffix.lower()
        project_dir = active_settings.upload_dir / project_id
        project_dir.mkdir(parents=True, exist_ok=True)
        stored_filename = f"{document_id}{suffix}"
        stored_path = project_dir / stored_filename
        stored_path.write_bytes(content)
        extraction_status = "pending_vision" if document_type in {"png", "jpeg"} else "extracted"
        try:
            document = database.add_document(
                {
                    "id": document_id,
                    "project_id": project_id,
                    "original_filename": filename,
                    "stored_filename": stored_filename,
                    "media_type": media_type,
                    "document_type": document_type,
                    "size_bytes": len(content),
                    "extraction_status": extraction_status,
                    "extracted_text": extracted_text,
                },
                now_iso(),
            )
        except Exception:
            stored_path.unlink(missing_ok=True)
            raise
        return document_view(document)

    @app.get("/api/projects/{project_id}/documents/{document_id}/file")
    def get_document_file(project_id: str, document_id: str) -> FileResponse:
        document = database.get_document(project_id, document_id)
        if document is None:
            raise HTTPException(status_code=404, detail="Document not found")
        path = active_settings.upload_dir / project_id / document["stored_filename"]
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Stored document not found")
        return FileResponse(
            path,
            media_type=document["media_type"],
            filename=document["original_filename"],
            content_disposition_type=(
                "inline" if document["document_type"] in {"png", "jpeg"} else "attachment"
            ),
            headers={"X-Content-Type-Options": "nosniff"},
        )

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if frontend_dist.is_dir():
        app.mount(
            "/assets",
            StaticFiles(directory=frontend_dist / "assets"),
            name="frontend-assets",
        )

        @app.get("/", include_in_schema=False)
        def frontend_index() -> FileResponse:
            return FileResponse(frontend_dist / "index.html")

    return app


app = create_app()
