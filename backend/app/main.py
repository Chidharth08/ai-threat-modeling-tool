from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from shutil import rmtree
from time import sleep
from typing import Callable
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .config import Settings
from .db import Database, DfdPublicationConflict
from .dfd import (
    DFDValidationError,
    assemble_dfd,
    build_provider_request,
    semantic_content,
    validate_authoritative_dfd,
    validate_layout,
)
from .documents import (
    DocumentExtraction,
    DocumentExtractionError,
    UnsupportedDocument,
    extract_document,
    identify_document,
)
from .providers.base import ProviderError, ProviderResult, StructuredProvider
from .providers.openrouter import OpenRouterProvider
from .knowledge.retrieval import RetrievalError, SearchSettings
from .knowledge.runtime_graph import Neo4jRuntimeGraphStore
from .threats import (
    ThreatGenerationService,
    ThreatOperationalError,
    ThreatPublicationError,
    ThreatValidationError,
)


SYSTEM_TYPES = {"web", "mobile", "pc", "embedded", "cloud", "ai"}
FRAMEWORKS = {"stride", "mitre_attack", "mitre_atlas", "owasp_llm_top_10"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ProjectSettingsPayload(BaseModel):
    system_types: list[str] = Field(min_length=1)
    frameworks: list[str] = Field(min_length=2)


class CloudConsentPayload(BaseModel):
    provider: str
    acknowledged: bool


class DfdSavePayload(BaseModel):
    dfd: dict
    layout: dict


def document_view(document: dict) -> dict:
    result = {
        key: value
        for key, value in document.items()
        if key not in {"stored_filename", "extracted_text"}
    }
    result["text_excerpt"] = document["extracted_text"][:1_000]
    result["preview_available"] = document["document_type"] in {"png", "jpeg"}
    result["extracted_assets"] = [
        {"asset_index": index, **{key: value for key, value in asset.items() if key != "stored_filename"}}
        for index, asset in enumerate(document.get("extracted_assets", []))
    ]
    return result


def project_view(project: dict) -> dict:
    result = dict(project)
    result["documents"] = [
        document_view(document) for document in result.get("documents", [])
    ]
    result["openrouter_consent_acknowledged"] = bool(
        result.pop("openrouter_consent_at", None)
    )
    return result


def create_app(
    settings: Settings | None = None,
    *,
    provider: StructuredProvider | None = None,
    fallback_provider: StructuredProvider | None = None,
    graph=None,
    document_extractor: Callable[..., DocumentExtraction] | None = None,
) -> FastAPI:
    active_settings = settings or Settings()
    active_settings.prepare()
    database = Database(active_settings.database_path)
    database.initialize()

    app = FastAPI(title="AI Threat Modeling PoC", version="0.2.0")
    app.state.settings = active_settings
    app.state.database = database
    app.state.provider = provider
    app.state.fallback_provider = fallback_provider
    app.state.graph = graph
    active_document_extractor = document_extractor or extract_document

    def project_or_404(project_id: str) -> dict:
        project = database.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        return project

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
        return project_view(project_or_404(project_id))

    @app.put("/api/projects/{project_id}/settings")
    def update_project_settings(project_id: str, payload: ProjectSettingsPayload) -> dict:
        project_or_404(project_id)
        system_types = list(dict.fromkeys(payload.system_types))
        frameworks = list(dict.fromkeys(payload.frameworks))
        if not set(system_types).issubset(SYSTEM_TYPES):
            raise HTTPException(status_code=422, detail="Unknown system type")
        if not set(frameworks).issubset(FRAMEWORKS):
            raise HTTPException(status_code=422, detail="Unknown threat framework")
        if not {"stride", "mitre_attack"}.issubset(frameworks):
            raise HTTPException(
                status_code=422,
                detail="STRIDE and MITRE ATT&CK are required for the PoC",
            )
        if "ai" in system_types and "mitre_atlas" not in frameworks:
            raise HTTPException(
                status_code=422,
                detail="MITRE ATLAS is required when AI is a system type",
            )
        project = database.update_project_settings(
            project_id, system_types, frameworks, now_iso()
        )
        return project_view(project)

    @app.post("/api/projects/{project_id}/cloud-consent")
    def acknowledge_cloud(project_id: str, payload: CloudConsentPayload) -> dict:
        project_or_404(project_id)
        if payload.provider != "openrouter" or payload.acknowledged is not True:
            raise HTTPException(
                status_code=422,
                detail="Explicit OpenRouter acknowledgement is required",
            )
        project = database.record_openrouter_consent(project_id, now_iso())
        return project_view(project)

    @app.delete("/api/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_project(project_id: str) -> Response:
        project_or_404(project_id)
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
        project_or_404(project_id)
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
            extraction = await run_in_threadpool(
                active_document_extractor,
                document_type,
                content,
                active_settings.max_extracted_chars,
                max_pages=active_settings.docling_max_pages,
                max_images=active_settings.max_extracted_image_assets,
                max_image_bytes=active_settings.max_extracted_image_bytes,
                timeout_seconds=active_settings.docling_timeout_seconds,
                images_scale=active_settings.docling_images_scale,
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
        written_paths = []
        extraction_status = (
            "pending_vision" if document_type in {"png", "jpeg"} else "extracted"
        )
        try:
            stored_path.write_bytes(content)
            written_paths.append(stored_path)
            extracted_assets = []
            for index, asset in enumerate(extraction.assets, 1):
                page = asset.page_number if asset.page_number is not None else 0
                asset_filename = f"{document_id}-docling-{asset.kind}-p{page}-{index}.png"
                asset_path = project_dir / asset_filename
                asset_path.write_bytes(asset.data)
                written_paths.append(asset_path)
                extracted_assets.append(
                    {
                        "stored_filename": asset_filename,
                        "kind": asset.kind,
                        "page_number": asset.page_number,
                        "media_type": asset.media_type,
                        "size_bytes": len(asset.data),
                        "include_in_model": asset.include_in_model,
                    }
                )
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
                    "extracted_text": extraction.text,
                    "extracted_assets": extracted_assets,
                },
                now_iso(),
            )
        except Exception:
            for path in written_paths:
                path.unlink(missing_ok=True)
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
                "inline"
                if document["document_type"] in {"png", "jpeg"}
                else "attachment"
            ),
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.get("/api/projects/{project_id}/documents/{document_id}/assets/{asset_index}")
    def get_document_asset(project_id: str, document_id: str, asset_index: int) -> FileResponse:
        document = database.get_document(project_id, document_id)
        if document is None:
            raise HTTPException(status_code=404, detail="Document not found")
        assets = document.get("extracted_assets", [])
        if asset_index < 0 or asset_index >= len(assets):
            raise HTTPException(status_code=404, detail="Extracted asset not found")
        project_dir = (active_settings.upload_dir / project_id).resolve()
        path = (project_dir / assets[asset_index]["stored_filename"]).resolve()
        if path.parent != project_dir or not path.is_file():
            raise HTTPException(status_code=404, detail="Extracted asset not found")
        return FileResponse(
            path,
            media_type=assets[asset_index]["media_type"],
            content_disposition_type="inline",
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.post(
        "/api/projects/{project_id}/dfd/generate",
        status_code=status.HTTP_201_CREATED,
    )
    def generate_dfd(project_id: str) -> dict:
        project = project_or_404(project_id)
        documents = project["documents"]
        if not documents:
            raise HTTPException(status_code=409, detail="Upload a design document first")
        if not project["system_types"] or not project["frameworks"]:
            raise HTTPException(status_code=409, detail="Save system types and frameworks first")
        if not project.get("openrouter_consent_at"):
            raise HTTPException(
                status_code=409,
                detail="Acknowledge OpenRouter cloud processing before generation",
            )

        active_provider = app.state.provider
        if active_provider is None:
            if not active_settings.openrouter_api_key:
                raise HTTPException(
                    status_code=503,
                    detail="OPENROUTER_API_KEY is not configured",
                )
            active_provider = OpenRouterProvider(
                api_key=active_settings.openrouter_api_key,
                model=active_settings.openrouter_model,
                timeout_ms=active_settings.openrouter_timeout_ms,
                max_output_tokens=active_settings.openrouter_max_output_tokens,
                max_cost_usd=active_settings.openrouter_max_cost_usd,
                prompt_cost_per_token=active_settings.openrouter_prompt_cost_per_token,
                completion_cost_per_token=active_settings.openrouter_completion_cost_per_token,
            )
        try:
            request = build_provider_request(
                project,
                documents,
                active_settings.upload_dir,
                active_settings.max_dfd_prompt_chars,
                active_settings.max_multimodal_request_bytes,
            )
        except DFDValidationError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

        current = database.get_dfd(project_id)
        version = 1
        dfd_id = None
        if current:
            dfd_id = current["dfd"]["dfd_id"]
            version = current["dfd"]["dfd_version"] + (
                1 if current["dfd"]["status"] == "approved" else 0
            )

        last_validation_error: DFDValidationError | None = None
        for attempt in range(2):
            try:
                provider_result = active_provider.generate_structured(request)
                output = (
                    provider_result.output_or_raise()
                    if isinstance(provider_result, ProviderResult)
                    else provider_result
                )
                dfd, layout = assemble_dfd(
                    output,
                    project,
                    documents,
                    dfd_id=dfd_id,
                    version=version,
                )
                record = database.save_dfd(project_id, dfd, layout, now_iso())
                return {
                    **record,
                    "provider": active_provider.name,
                    "model": active_provider.model,
                }
            except DFDValidationError as error:
                last_validation_error = error
                if attempt == 0:
                    correction = (
                        "The previous output was rejected by deterministic validation: "
                        f"{error}. Return a fully corrected JSON object."
                    )
                    if str(error) == "Model DFD quote does not occur in its source document":
                        correction += (
                            " Omit the quote field from every evidence item in the corrected "
                            "response. Keep each exact document_id and a human-readable locator."
                        )
                    request = replace(
                        request,
                        prompt=f"{request.prompt}\n\nCORRECTION REQUIRED\n{correction}",
                    )
                    continue
            except ProviderError as error:
                if attempt == 0 and error.retryable:
                    sleep(active_settings.provider_retry_delay_seconds)
                    continue
                provider_status = {
                    "rate_limited": 429,
                    "provider_unavailable": 503,
                    "provider_timeout": 504,
                }.get(error.code, 502)
                raise HTTPException(status_code=provider_status, detail=str(error)) from error
        raise HTTPException(
            status_code=422,
            detail=str(last_validation_error or "Model DFD output was invalid"),
        )

    @app.get("/api/projects/{project_id}/dfd")
    def get_dfd(project_id: str) -> dict:
        project_or_404(project_id)
        record = database.get_dfd(project_id)
        if record is None:
            raise HTTPException(status_code=404, detail="DFD not found")
        return record

    @app.put("/api/projects/{project_id}/dfd")
    def save_dfd(project_id: str, payload: DfdSavePayload) -> dict:
        project = project_or_404(project_id)
        current = database.get_dfd(project_id)
        if current is None:
            raise HTTPException(status_code=404, detail="Generate a DFD first")
        candidate = deepcopy(payload.dfd)
        candidate["project_id"] = project_id
        candidate["dfd_id"] = current["dfd"]["dfd_id"]
        candidate["system_types"] = list(project["system_types"])
        candidate.pop("approved_at", None)

        semantic_changed = semantic_content(candidate) != semantic_content(current["dfd"])
        if current["dfd"]["status"] == "approved" and semantic_changed:
            candidate["status"] = "draft"
            candidate["dfd_version"] = current["dfd"]["dfd_version"] + 1
        elif current["dfd"]["status"] == "approved":
            candidate["status"] = "approved"
            candidate["dfd_version"] = current["dfd"]["dfd_version"]
            candidate["approved_at"] = current["dfd"]["approved_at"]
        else:
            candidate["status"] = "draft"
            candidate["dfd_version"] = current["dfd"]["dfd_version"]
        try:
            validate_authoritative_dfd(candidate, project["documents"])
            validate_layout(payload.layout, candidate)
        except DFDValidationError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        return database.save_dfd(project_id, candidate, payload.layout, now_iso())

    @app.post("/api/projects/{project_id}/dfd/approve")
    def approve_dfd(project_id: str) -> dict:
        project = project_or_404(project_id)
        current = database.get_dfd(project_id)
        if current is None:
            raise HTTPException(status_code=404, detail="DFD not found")
        if current["dfd"]["status"] == "approved":
            return current
        approved = deepcopy(current["dfd"])
        approved["status"] = "approved"
        approved["approved_at"] = now_iso()
        try:
            validate_authoritative_dfd(approved, project["documents"])
        except DFDValidationError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        return database.save_dfd(project_id, approved, current["layout"], now_iso())

    @app.get("/api/projects/{project_id}/threats")
    def list_threat_sets(project_id: str) -> list[dict]:
        project_or_404(project_id)
        return database.list_threat_sets(project_id)

    @app.get("/api/projects/{project_id}/threats/{threat_set_id}")
    def get_threat_set(project_id: str, threat_set_id: str) -> dict:
        project_or_404(project_id)
        result = database.get_threat_set(project_id, threat_set_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Threat set not found")
        return result

    @app.post(
        "/api/projects/{project_id}/threats/generate",
        status_code=status.HTTP_201_CREATED,
    )
    def generate_threats(project_id: str) -> dict:
        project = project_or_404(project_id)
        current = database.get_dfd(project_id)
        if current is None or current["dfd"]["status"] != "approved":
            raise HTTPException(
                status_code=409,
                detail="Threat generation requires an approved DFD",
            )
        if not project.get("openrouter_consent_at"):
            raise HTTPException(
                status_code=409,
                detail="Acknowledge OpenRouter cloud processing before generation",
            )
        if not {"stride", "mitre_attack"}.issubset(project["frameworks"]):
            raise HTTPException(
                status_code=409,
                detail="STRIDE and MITRE ATT&CK settings are required",
            )

        def configured_provider(model: str) -> OpenRouterProvider:
            if not active_settings.openrouter_api_key:
                raise HTTPException(
                    status_code=503,
                    detail="OPENROUTER_API_KEY is not configured",
                )
            return OpenRouterProvider(
                api_key=active_settings.openrouter_api_key,
                model=model,
                timeout_ms=active_settings.openrouter_timeout_ms,
                max_output_tokens=active_settings.openrouter_max_output_tokens,
                max_cost_usd=active_settings.openrouter_max_cost_usd,
                prompt_cost_per_token=active_settings.openrouter_prompt_cost_per_token,
                completion_cost_per_token=active_settings.openrouter_completion_cost_per_token,
                embedding_model=active_settings.openrouter_embedding_model,
                embedding_dimensions=active_settings.openrouter_embedding_dimensions,
            )

        primary = app.state.provider or configured_provider(active_settings.openrouter_model)
        fallback = app.state.fallback_provider
        if fallback is None and app.state.provider is None:
            fallback = configured_provider(active_settings.openrouter_fallback_model)

        runtime_graph = app.state.graph
        owns_graph = runtime_graph is None
        if runtime_graph is None:
            if not active_settings.neo4j_runtime_password:
                raise HTTPException(
                    status_code=503,
                    detail="NEO4J_RUNTIME_PASSWORD is not configured",
                )
            try:
                runtime_graph = Neo4jRuntimeGraphStore.connect(
                    uri=active_settings.neo4j_uri,
                    username=active_settings.neo4j_runtime_username,
                    password=active_settings.neo4j_runtime_password,
                    database=active_settings.neo4j_database,
                    fulltext_index=active_settings.neo4j_fulltext_index,
                    vector_index=active_settings.neo4j_vector_index,
                )
            except Exception as error:
                raise HTTPException(
                    status_code=503,
                    detail="Neo4j knowledge retrieval is unavailable",
                ) from error

        def record_run(**values) -> None:
            database.record_model_run(
                run_id=str(uuid4()),
                project_id=project_id,
                created_at=values.pop("started_at"),
                **values,
            )

        try:
            service = ThreatGenerationService(
                primary_provider=primary,
                fallback_provider=fallback,
                graph=runtime_graph,
                reload_dfd=lambda: database.get_dfd(project_id),
                search_settings=SearchSettings(
                    lexical_limit=active_settings.knowledge_lexical_limit,
                    vector_limit=active_settings.knowledge_vector_limit,
                    seed_limit=active_settings.knowledge_seed_limit,
                    evidence_limit=active_settings.knowledge_evidence_limit,
                    edge_limit=active_settings.knowledge_edge_limit,
                    rrf_constant=active_settings.knowledge_rrf_constant,
                    relationship_allowlist=frozenset(
                        active_settings.knowledge_relationship_allowlist
                    ),
                ),
                retry_delay_seconds=active_settings.provider_retry_delay_seconds,
                run_recorder=record_run,
            )
            result = service.generate(project, current["dfd"])
            return database.save_threat_set(
                result, expected_approved_at=current["dfd"]["approved_at"]
            )
        except ThreatPublicationError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except ThreatValidationError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except RetrievalError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except ThreatOperationalError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        except DfdPublicationConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        finally:
            if owns_graph and runtime_graph is not None:
                runtime_graph.close()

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
