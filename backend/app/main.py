from copy import deepcopy
import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from shutil import rmtree
from time import sleep
from typing import Callable
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .config import Settings
from .generation_checkpoint import GENERATION_FORMAT, GenerationCheckpoint, PROMPT_SCHEMA_VERSION, digest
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
from .knowledge.mapping import MappingFramework
from .knowledge.models import Dataset, RecordType
from .threats import (
    CURRENT_MAPPING_PROMPT_VERSION,
    ThreatGenerationService,
    ThreatOperationalError,
    ThreatPublicationError,
    ThreatValidationError,
)
from .review import ReviewGraphUnavailable, ReviewValidationError, apply_review
from .reports import REPORT_SCOPES, report_sections, render_docx, render_pdf
from .change import STRATEGIES, carry_forward, diff_dfd_targets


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
    change_strategy: Literal["regenerate_all", "update_affected", "keep_existing"] | None = None


class DfdGeneratePayload(BaseModel):
    change_strategy: Literal["regenerate_all", "update_affected", "keep_existing"] | None = None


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

    def source_threat_set(project_id: str, dfd: dict) -> dict | None:
        sets = database.list_threat_sets(project_id)
        return next((item for item in sets
                     if item["dfd_id"] == dfd["dfd_id"]
                     and item["dfd_version"] == dfd["dfd_version"]), None) or (sets[0] if sets else None)

    def required_change(project_id: str, current_dfd: dict, strategy: str | None) -> dict | None:
        if current_dfd["status"] != "approved":
            return None
        source = source_threat_set(project_id, current_dfd)
        if source is None:
            return None
        if strategy is None:
            raise HTTPException(status_code=409, detail="Choose how to handle existing threats before changing the approved DFD")
        if strategy not in STRATEGIES:
            raise HTTPException(status_code=422, detail="Unknown DFD change strategy")
        prior = database.get_dfd_change(project_id)
        baseline = prior["source_dfd"] if prior and prior["source_threat_set_id"] == source["threat_set_id"] else current_dfd
        return {"source_dfd": baseline, "source_threat_set_id": source["threat_set_id"], "strategy": strategy}

    @app.post(
        "/api/projects/{project_id}/dfd/generate",
        status_code=status.HTTP_201_CREATED,
    )
    def generate_dfd(project_id: str, payload: DfdGeneratePayload | None = None) -> dict:
        project = project_or_404(project_id)
        current = database.get_dfd(project_id)
        pending_change = required_change(project_id, current["dfd"], payload.change_strategy if payload else None) if current else None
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
                model=active_settings.openrouter_dfd_model,
                timeout_ms=active_settings.openrouter_timeout_ms,
                max_output_tokens=active_settings.openrouter_max_output_tokens,
                max_cost_usd=active_settings.openrouter_max_cost_usd,
                prompt_cost_per_token=active_settings.openrouter_dfd_prompt_cost_per_token,
                completion_cost_per_token=active_settings.openrouter_dfd_completion_cost_per_token,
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
                if current and current["dfd"]["status"] == "approved" and semantic_content(dfd) == semantic_content(current["dfd"]):
                    record = current
                else:
                    record = database.save_dfd(project_id, dfd, layout, now_iso(), pending_change=pending_change)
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

    @app.get("/api/projects/{project_id}/dfd/change")
    def get_dfd_change(project_id: str) -> dict | None:
        project = project_or_404(project_id)
        pending = database.get_dfd_change(project_id)
        if pending is None:
            return None
        current = database.get_dfd(project_id)
        source = database.get_threat_set(project_id, pending["source_threat_set_id"])
        diff = diff_dfd_targets(pending["source_dfd"], current["dfd"],
                                old_frameworks=source["frameworks"],
                                new_frameworks=project["frameworks"]) if current and source else None
        missing_baseline = bool(source and source["dfd_version"] != pending["source_dfd"]["dfd_version"])
        return {key: pending[key] for key in ("source_threat_set_id", "strategy", "draft_version", "status", "result_threat_set_id")} | {
            "source_dfd_version": pending["source_dfd"]["dfd_version"],
            "added": sorted(diff.added) if diff else [],
            "changed": sorted(diff.changed) if diff else [],
            "removed": sorted(diff.removed) if diff else [],
            "full_reason": "Approved source DFD snapshot unavailable" if missing_baseline else diff.full_reason if diff else "Current DFD or source threat set unavailable",
        }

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
        pending_change = required_change(project_id, current["dfd"], payload.change_strategy) if semantic_changed else None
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
        return database.save_dfd(project_id, candidate, payload.layout, now_iso(), pending_change=pending_change)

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

    @app.post("/api/projects/{project_id}/threats/{threat_set_id}/review")
    def review_threats(project_id: str, threat_set_id: str, payload: dict) -> dict:
        project_or_404(project_id)
        current = database.get_threat_set(project_id, threat_set_id)
        if current is None:
            raise HTTPException(status_code=404, detail="Threat set not found")
        graph_for_review = app.state.graph
        owns_graph = False
        try:
            try:
                reviewed = apply_review(current, payload, graph_for_review)
            except ReviewValidationError as error:
                if str(error) != "Knowledge graph is required for mapping edits":
                    raise
                if not active_settings.neo4j_runtime_password:
                    raise HTTPException(status_code=503, detail="Neo4j knowledge validation is unavailable") from error
                try:
                    graph_for_review = Neo4jRuntimeGraphStore.connect(
                        uri=active_settings.neo4j_uri,
                        username=active_settings.neo4j_runtime_username,
                        password=active_settings.neo4j_runtime_password,
                        database=active_settings.neo4j_database,
                        fulltext_index=active_settings.neo4j_fulltext_index,
                        vector_index=active_settings.neo4j_vector_index,
                    )
                    owns_graph = True
                    reviewed = apply_review(current, payload, graph_for_review)
                except HTTPException:
                    raise
                except ReviewValidationError:
                    raise
                except Exception as graph_error:
                    raise HTTPException(status_code=503, detail="Neo4j knowledge validation is unavailable") from graph_error
            return database.replace_threat_set(reviewed)
        except ReviewValidationError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except ReviewGraphUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        finally:
            if owns_graph:
                graph_for_review.close()

    def export_set(project_id: str, threat_set_id: str) -> tuple[dict, dict]:
        project = project_or_404(project_id)
        result = database.get_threat_set(project_id, threat_set_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Threat set not found")
        return project, result

    def download(data: bytes, media_type: str, filename: str) -> Response:
        return Response(
            content=data, media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def report_for(project_id: str, threat_set_id: str, scope: str) -> tuple[list, str]:
        if scope not in REPORT_SCOPES:
            raise HTTPException(status_code=422, detail="Report scope must be reviewed or draft")
        project, threat_set = export_set(project_id, threat_set_id)
        current = database.get_dfd(project_id)
        sections = report_sections(project, threat_set, current["dfd"] if current else None,
                                   scope=scope)
        prefix = "threat-draft" if scope == "draft" else "threat-report"
        return sections, f"{prefix}-{threat_set_id}"

    @app.get("/api/projects/{project_id}/threats/{threat_set_id}/export.docx")
    def export_threat_docx(project_id: str, threat_set_id: str, scope: str = "reviewed") -> Response:
        sections, name = report_for(project_id, threat_set_id, scope)
        return download(
            render_docx(sections),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            f"{name}.docx",
        )

    @app.get("/api/projects/{project_id}/threats/{threat_set_id}/export.pdf")
    def export_threat_pdf(project_id: str, threat_set_id: str, scope: str = "reviewed") -> Response:
        sections, name = report_for(project_id, threat_set_id, scope)
        return download(render_pdf(sections), "application/pdf", f"{name}.pdf")

    @app.get("/api/projects/{project_id}/threats/{threat_set_id}/export.json")
    def export_threat_json(project_id: str, threat_set_id: str) -> Response:
        _, threat_set = export_set(project_id, threat_set_id)
        return download(json.dumps(threat_set, ensure_ascii=False, indent=2).encode("utf-8"), "application/json", f"threat-set-{threat_set_id}.json")

    @app.get("/api/projects/{project_id}/dfd/export.json")
    def export_dfd_json(project_id: str) -> Response:
        project_or_404(project_id)
        current = database.get_dfd(project_id)
        if current is None:
            raise HTTPException(status_code=404, detail="DFD not found")
        return download(json.dumps(current["dfd"], ensure_ascii=False, indent=2).encode("utf-8"), "application/json", f"dfd-{current['dfd']['dfd_id']}.json")

    def _run_threat_generation(project_id: str, *, target_ids: set[str] | None = None,
                               source_set: dict | None = None, diff=None,
                               expected_change: dict | None = None,
                               resume_checkpoint: bool = False,
                               resume_mapping_effort: str | None = None,
                               resume_mapping_max_tokens: int | None = None) -> dict:
        if (resume_mapping_effort is not None or resume_mapping_max_tokens is not None) and not resume_checkpoint:
            raise HTTPException(status_code=400, detail="Mapping override requires checkpoint resume")
        if resume_mapping_effort is not None and resume_mapping_effort not in {
            "none", "minimal", "low", "medium", "high", "xhigh", "max"
        }:
            raise HTTPException(status_code=400, detail="Invalid mapping reasoning effort")
        if resume_mapping_max_tokens is not None and resume_mapping_max_tokens < 1:
            raise HTTPException(status_code=400, detail="Mapping max tokens must be positive")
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
                temperature=active_settings.openrouter_temperature,
                reasoning_effort=(active_settings.openrouter_threat_reasoning_effort
                                  if model == "deepseek/deepseek-v4.1-flash" else None),
                provider_order=(active_settings.openrouter_threat_provider_order
                                if model == "deepseek/deepseek-v4.1-flash" else ()),
            )

        needs_model = target_ids is None or bool(target_ids)
        primary = (app.state.provider or configured_provider(active_settings.openrouter_model)) if needs_model else None
        fallback = app.state.fallback_provider
        if needs_model and fallback is None and app.state.provider is None and active_settings.openrouter_fallback_model:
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
            model_runs.append(dict(values))
            database.record_model_run(
                run_id=str(uuid4()),
                project_id=project_id,
                created_at=values.pop("started_at"),
                **values,
            )

        model_runs: list[dict] = []
        graph_import_id = None
        stage_settings = {
            "enumeration": {"reasoning_effort": active_settings.threat_enumeration_reasoning_effort,
                            "max_tokens": active_settings.threat_enumeration_max_output_tokens},
            "mapping": {"reasoning_effort": active_settings.threat_mapping_reasoning_effort,
                        "max_tokens": active_settings.threat_mapping_max_output_tokens},
            "review": {"reasoning_effort": active_settings.threat_review_reasoning_effort,
                       "max_tokens": active_settings.threat_review_max_output_tokens},
        }

        def empty_response_rate() -> float | None:
            if any(run.get("error_code") == "empty_response" and
                   any("error_code" not in call for call in run.get("call_details", []))
                   for run in model_runs):
                return None  # Legacy failed attempts did not retain per-call classification.
            calls = [call for run in model_runs for call in run.get("call_details", [])]
            return sum(call.get("error_code") == "empty_response" for call in calls) / len(calls) if calls else 0.0

        def save_capture(status: str, *, result: dict | None = None,
                         error_code: str | None = None, error_message: str | None = None) -> None:
            capture_dir = active_settings.evaluation_capture_dir
            if capture_dir is None or service is None:
                return
            capture_dir.mkdir(parents=True, exist_ok=True)
            capture_id = result["threat_set_id"] if result else str(uuid4())
            payload = {
                "run_id": capture_id, "status": status, "project_id": project_id,
                "dfd_id": current["dfd"]["dfd_id"], "dfd_version": current["dfd"]["dfd_version"],
                "graph_import_id": graph_import_id,
                "provider": result.get("provider") if result else None,
                "model": result.get("model") if result else None,
                "error_code": error_code,
                "error_message": error_message[:500] if error_message else None,
                "traces": service.evaluation_traces,
                "mapping_attempts": service.mapping_attempts,
                "enumeration_attempts": service.enumeration_attempts,
                "provider_attempts": (checkpoint.data.get("provider_attempts", []) if checkpoint else
                                      [call for run in model_runs for call in run.get("call_details", [])]),
                "excluded_candidates": service.excluded_candidates,
                "over_budget_candidates": service.over_budget_candidates,
                "near_duplicate_candidates": service.near_duplicate_candidates,
                "gap_check": service.gap_check,
                "enumeration_exclusion_rate": service.enumeration_exclusion_rate,
                "mapping_exclusion_rate": service.mapping_exclusion_rate,
                "empty_response_rate": empty_response_rate(),
                "run_cost_usd": service.run_cost_usd,
                "run_cost_estimated": service.run_cost_estimated,
                "operational": {"model_runs": model_runs, "stage_settings": stage_settings,
                                "mapping_prompt_version": service.mapping_prompt_version,
                                "max_candidates": service.max_candidates,
                                "gap_check_max": service.gap_check_max,
                                "near_duplicate_similarity": service.near_duplicate_similarity,
                                "parallel_calls": service.parallel_calls,
                                "applied_resume_overrides": service.applied_resume_overrides,
                                "run_cost_ceiling_usd": service.max_run_cost_usd},
            }
            (capture_dir / f"{capture_id}.json").write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
            )

        service = None
        try:
            graph_manifest = None
            if hasattr(runtime_graph, "active_snapshot_manifest"):
                graph_import_id, graph_manifest = runtime_graph.active_snapshot_manifest()
            checkpoint = None
            initial_run_cost_usd = 0.0
            initial_run_cost_estimated = False
            if target_ids is None:
                checkpoint_name = f"{project_id}-{digest(primary.model)[:12]}.json"
                checkpoint_path = active_settings.threat_checkpoint_dir / checkpoint_name
                saved_identity = None
                if resume_checkpoint:
                    if not checkpoint_path.exists():
                        raise HTTPException(status_code=409, detail="No generation checkpoint exists to resume")
                    saved_identity = json.loads(checkpoint_path.read_text(encoding="utf-8")).get("identity", {})
                    if saved_identity.get("generation_format") != GENERATION_FORMAT:
                        raise HTTPException(status_code=409, detail=(
                            "The generation checkpoint was written by an older generation format; "
                            "start a fresh run"))
                    if "stage_settings" in saved_identity:
                        stage_settings = deepcopy(saved_identity["stage_settings"])
                    else:
                        # Checkpoints created before per-stage settings retain their
                        # saved enumeration effort and the historical 8192 mapping/review cap.
                        stage_settings = {
                            "enumeration": {"reasoning_effort": saved_identity.get("enumeration_reasoning_effort", "low"),
                                            "max_tokens": saved_identity.get("enumeration_max_output_tokens", 32768)},
                            "mapping": {"reasoning_effort": saved_identity.get("reasoning_effort", "high"),
                                        "max_tokens": 8192},
                            "review": {"reasoning_effort": saved_identity.get("reasoning_effort", "high"),
                                       "max_tokens": 8192},
                        }
                checkpoint_identity = {
                    "dfd_digest": digest(current["dfd"]),
                    "model": primary.model,
                    "graph_import_id": graph_import_id,
                    "graph_manifest_digest": digest(graph_manifest),
                    "prompt_schema_version": (saved_identity.get("prompt_schema_version", PROMPT_SCHEMA_VERSION)
                                              if saved_identity is not None else PROMPT_SCHEMA_VERSION),
                    "batch_size": active_settings.threat_mapping_batch_size,
                    "enumeration_batch_size": active_settings.threat_enumeration_batch_size,
                    "enumeration_max_output_tokens": stage_settings["enumeration"]["max_tokens"],
                    "enumeration_reasoning_effort": stage_settings["enumeration"]["reasoning_effort"],
                    "provider_order": list(active_settings.openrouter_threat_provider_order),
                    "temperature": active_settings.openrouter_temperature,
                    "reasoning_effort": (saved_identity["reasoning_effort"] if saved_identity is not None else active_settings.openrouter_threat_reasoning_effort
                                          if primary.model == "deepseek/deepseek-v4.1-flash" else None),
                    "max_excluded_fraction": active_settings.threat_max_excluded_fraction,
                    "embedding_model": active_settings.openrouter_embedding_model,
                    "retrieval_settings": {
                        "lexical_limit": active_settings.knowledge_lexical_limit,
                        "vector_limit": active_settings.knowledge_vector_limit,
                        "seed_limit": active_settings.knowledge_seed_limit,
                        "evidence_limit": active_settings.knowledge_evidence_limit,
                        "edge_limit": active_settings.knowledge_edge_limit,
                        "rrf_constant": active_settings.knowledge_rrf_constant,
                        "relationships": list(active_settings.knowledge_relationship_allowlist),
                    },
                    "frameworks": project["frameworks"],
                }
                if saved_identity is None or "stage_settings" in saved_identity:
                    checkpoint_identity["stage_settings"] = stage_settings
                checkpoint_identity["generation_format"] = GENERATION_FORMAT
                checkpoint_identity["max_candidates"] = (
                    saved_identity["max_candidates"] if saved_identity is not None
                    else active_settings.threat_max_candidates)
                for key, value in (("gap_check_max", active_settings.threat_gap_check_max),
                                   ("near_duplicate_similarity", active_settings.threat_near_duplicate_similarity)):
                    checkpoint_identity[key] = saved_identity[key] if saved_identity is not None else value
                if saved_identity is None or "mapping_prompt_version" in saved_identity:
                    checkpoint_identity["mapping_prompt_version"] = (
                        saved_identity["mapping_prompt_version"] if saved_identity is not None else CURRENT_MAPPING_PROMPT_VERSION)
                try:
                    checkpoint = GenerationCheckpoint(
                        checkpoint_path,
                        checkpoint_identity, resume=resume_checkpoint,
                    )
                except ValueError as error:
                    raise HTTPException(status_code=409, detail=str(error)) from error
                if resume_checkpoint:
                    model_runs.extend(deepcopy(checkpoint.data.get("model_runs", [])))
                    saved_attempts = checkpoint.data.get("provider_attempts", [])
                    initial_run_cost_usd += sum(item.get("cost_usd", 0.0) for item in saved_attempts)
                    initial_run_cost_estimated = any(item.get("cost_estimated", False) for item in saved_attempts)
                    for old_run in model_runs:
                        if any("cost_usd" in call for call in old_run.get("call_details", [])):
                            continue
                        usage = old_run.get("usage", {})
                        initial_run_cost_usd += (
                            usage.get("prompt_tokens", 0) * active_settings.openrouter_prompt_cost_per_token
                            + usage.get("completion_tokens", 0) * active_settings.openrouter_completion_cost_per_token
                        )
                        initial_run_cost_estimated = True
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
                mapping_batch_size=active_settings.threat_mapping_batch_size,
                enumeration_batch_size=active_settings.threat_enumeration_batch_size,
                enumeration_max_output_tokens=stage_settings["enumeration"]["max_tokens"],
                enumeration_reasoning_effort=stage_settings["enumeration"]["reasoning_effort"],
                mapping_max_output_tokens=stage_settings["mapping"]["max_tokens"],
                mapping_reasoning_effort=stage_settings["mapping"]["reasoning_effort"],
                review_max_output_tokens=stage_settings["review"]["max_tokens"],
                review_reasoning_effort=stage_settings["review"]["reasoning_effort"],
                mapping_prompt_version=(checkpoint.identity.get("mapping_prompt_version", "parent-preference-v1")
                                        if checkpoint else CURRENT_MAPPING_PROMPT_VERSION),
                max_candidates=(checkpoint.identity["max_candidates"] if checkpoint
                                else active_settings.threat_max_candidates),
                gap_check_max=(checkpoint.identity["gap_check_max"] if checkpoint
                               else active_settings.threat_gap_check_max),
                near_duplicate_similarity=(checkpoint.identity["near_duplicate_similarity"] if checkpoint
                                           else active_settings.threat_near_duplicate_similarity),
                parallel_calls=active_settings.threat_parallel_calls,
                mapping_retry_max_output_tokens=active_settings.threat_mapping_retry_max_output_tokens,
                max_consecutive_budget_exhaustions=active_settings.threat_max_consecutive_budget_exhaustions,
                max_run_cost_usd=active_settings.threat_max_run_cost_usd,
                initial_run_cost_usd=initial_run_cost_usd,
                initial_run_cost_estimated=initial_run_cost_estimated,
                resume_mapping_override=({
                    "reasoning_effort": resume_mapping_effort or stage_settings["mapping"]["reasoning_effort"],
                    "max_tokens": resume_mapping_max_tokens or stage_settings["mapping"]["max_tokens"],
                } if (resume_mapping_effort is not None or resume_mapping_max_tokens is not None) else None),
                max_excluded_fraction=active_settings.threat_max_excluded_fraction,
                checkpoint=checkpoint,
            )
            result = service.generate(project, current["dfd"], target_ids=target_ids) if needs_model else None
            if source_set is not None:
                retained = [item for item in source_set["threats"] if item["target_id"] in diff.unchanged]
                invalid_retained = False
                for threat in retained:
                    for decision in threat["mapping_decisions"]:
                        framework = MappingFramework(decision["framework"])
                        dataset = Dataset.ATTACK if framework is MappingFramework.MITRE_ATTACK else Dataset.ATLAS
                        for identifier in decision["technique_ids"]:
                            try:
                                resolved = runtime_graph.resolve_mapping_target(framework, identifier)
                            except Exception as error:
                                raise HTTPException(status_code=503, detail="Neo4j mapping validation is unavailable") from error
                            if resolved is None or resolved.dataset is not dataset or resolved.record_type is not RecordType.TECHNIQUE or not resolved.active or resolved.revoked:
                                invalid_retained = True
                if invalid_retained or (result is not None and result["model"] != source_set["model"]):
                    chosen = next((item for item in (primary, fallback) if item is not None and item.model == result["model"]), None) if result else None
                    service.primary_provider = chosen or primary or app.state.provider or configured_provider(active_settings.openrouter_model)
                    service.fallback_provider = None
                    result = service.generate(project, current["dfd"])
                else:
                    try:
                        result = carry_forward(source_set, current["dfd"], diff, result)
                    except ValueError:
                        service.primary_provider = primary or app.state.provider or configured_provider(active_settings.openrouter_model)
                        service.fallback_provider = None
                        result = service.generate(project, current["dfd"])
            assert result is not None
            result["empty_response_rate"] = empty_response_rate()
            result["stage_settings"] = deepcopy(stage_settings)
            result["run_cost_usd"] = service.run_cost_usd
            result["run_cost_estimated"] = service.run_cost_estimated
            result["run_cost_ceiling_usd"] = service.max_run_cost_usd
            published = database.save_threat_set(
                result, expected_approved_at=current["dfd"]["approved_at"],
                expected_change=expected_change,
                excluded_candidates=service.excluded_candidates,
                mapping_attempts=service.mapping_attempts,
            )
            if checkpoint is not None and result["model"] == primary.model:
                checkpoint.complete()
            save_capture("published", result=published)
            return published
        except ThreatPublicationError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except ThreatValidationError as error:
            save_capture("rejected", error_code="invalid_model_output", error_message=str(error))
            raise HTTPException(status_code=422, detail=str(error)) from error
        except RetrievalError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except ThreatOperationalError as error:
            save_capture("failed", error_code=error.code, error_message=str(error))
            raise HTTPException(status_code=502, detail=str(error)) from error
        except DfdPublicationConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        finally:
            if owns_graph and runtime_graph is not None:
                runtime_graph.close()

    @app.post("/api/projects/{project_id}/threats/generate", status_code=status.HTTP_201_CREATED)
    def generate_threats(project_id: str, resume_checkpoint: bool = False,
                         resume_mapping_effort: str | None = None,
                         resume_mapping_max_tokens: int | None = None) -> dict:
        pending = database.get_dfd_change(project_id)
        if pending and pending["status"] == "pending":
            raise HTTPException(status_code=409, detail="Apply the pending DFD change choice first")
        return _run_threat_generation(
            project_id, resume_checkpoint=resume_checkpoint,
            resume_mapping_effort=resume_mapping_effort,
            resume_mapping_max_tokens=resume_mapping_max_tokens,
        )

    @app.post("/api/projects/{project_id}/threats/apply-dfd-change", status_code=status.HTTP_201_CREATED)
    def apply_dfd_change(project_id: str) -> dict:
        project = project_or_404(project_id)
        pending = database.get_dfd_change(project_id)
        current = database.get_dfd(project_id)
        if pending is None or pending["status"] != "pending":
            raise HTTPException(status_code=409, detail="No pending DFD change to apply")
        if current is None or current["dfd"]["status"] != "approved" or current["dfd"]["dfd_version"] != pending["draft_version"]:
            raise HTTPException(status_code=409, detail="Approve the changed DFD before applying its threat choice")
        if pending["strategy"] == "keep_existing":
            database.complete_dfd_change(project_id)
            return {"strategy": "keep_existing", "threat_set_id": pending["source_threat_set_id"]}
        source = database.get_threat_set(project_id, pending["source_threat_set_id"])
        if source is None:
            raise HTTPException(status_code=409, detail="Source threat set is unavailable for this DFD change")
        missing_baseline = source["dfd_id"] != pending["source_dfd"]["dfd_id"] or source["dfd_version"] != pending["source_dfd"]["dfd_version"]
        diff = diff_dfd_targets(pending["source_dfd"], current["dfd"],
                                old_frameworks=source["frameworks"], new_frameworks=project["frameworks"])
        if pending["strategy"] == "regenerate_all" or diff.full_reason or missing_baseline:
            result = _run_threat_generation(project_id, expected_change=pending)
        else:
            result = _run_threat_generation(project_id, target_ids=diff.affected, source_set=source, diff=diff, expected_change=pending)
        return result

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
