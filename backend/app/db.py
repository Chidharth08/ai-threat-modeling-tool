import json
import sqlite3
from pathlib import Path
from typing import Any


class DfdPublicationConflict(RuntimeError):
    pass


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _ensure_project_column(self, connection: sqlite3.Connection, name: str, definition: str) -> None:
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(projects)")}
        if name not in columns:
            connection.execute(f"ALTER TABLE projects ADD COLUMN {name} {definition}")

    def _ensure_document_column(self, connection: sqlite3.Connection, name: str, definition: str) -> None:
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(documents)")}
        if name not in columns:
            connection.execute(f"ALTER TABLE documents ADD COLUMN {name} {definition}")

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    original_filename TEXT NOT NULL,
                    stored_filename TEXT NOT NULL,
                    media_type TEXT NOT NULL,
                    document_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    extraction_status TEXT NOT NULL,
                    extracted_text TEXT NOT NULL,
                    extracted_assets_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_documents_project
                    ON documents(project_id);
                """
            )
            self._ensure_project_column(connection, "system_types_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_project_column(connection, "frameworks_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_project_column(connection, "openrouter_consent_at", "TEXT")
            self._ensure_document_column(
                connection, "extracted_assets_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS dfds (
                    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
                    dfd_id TEXT NOT NULL,
                    dfd_version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    layout_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    approved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS threat_sets (
                    threat_set_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    dfd_id TEXT NOT NULL,
                    dfd_version INTEGER NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    content_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_threat_sets_project_created
                    ON threat_sets(project_id, created_at DESC);

                CREATE TABLE IF NOT EXISTS excluded_threat_candidates (
                    threat_set_id TEXT NOT NULL REFERENCES threat_sets(threat_set_id) ON DELETE CASCADE,
                    candidate_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    PRIMARY KEY (threat_set_id, candidate_id)
                );

                CREATE TABLE IF NOT EXISTS threat_mapping_attempts (
                    threat_set_id TEXT NOT NULL REFERENCES threat_sets(threat_set_id) ON DELETE CASCADE,
                    attempt_index INTEGER NOT NULL,
                    content_json TEXT NOT NULL,
                    PRIMARY KEY (threat_set_id, attempt_index)
                );

                CREATE TABLE IF NOT EXISTS dfd_changes (
                    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
                    source_dfd_json TEXT NOT NULL,
                    source_threat_set_id TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    draft_version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    result_threat_set_id TEXT
                );

                CREATE TABLE IF NOT EXISTS model_runs (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    task TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error_code TEXT,
                    created_at TEXT NOT NULL,
                    completed_at TEXT,
                    latency_ms REAL,
                    usage_json TEXT NOT NULL DEFAULT '{}',
                    call_details_json TEXT NOT NULL DEFAULT '[]',
                    empty_response_count INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0
                );
                """
            )
            model_run_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(model_runs)")
            }
            for name, definition in (
                ("completed_at", "TEXT"),
                ("latency_ms", "REAL"),
                ("usage_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("call_details_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("empty_response_count", "INTEGER NOT NULL DEFAULT 0"),
                ("cost_usd", "REAL NOT NULL DEFAULT 0"),
            ):
                if name not in model_run_columns:
                    connection.execute(
                        f"ALTER TABLE model_runs ADD COLUMN {name} {definition}"
                    )

    @staticmethod
    def _decode_project(row: sqlite3.Row | dict) -> dict[str, Any]:
        raw = dict(row)
        project = {
            key: raw[key]
            for key in (
                "id", "name", "created_at", "updated_at", "system_types_json",
                "frameworks_json", "openrouter_consent_at", "document_count",
            )
            if key in raw
        }
        project["system_types"] = json.loads(project.pop("system_types_json", "[]"))
        project["frameworks"] = json.loads(project.pop("frameworks_json", "[]"))
        return project

    def create_project(self, project_id: str, name: str, now: str) -> dict[str, Any]:
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO projects(id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (project_id, name, now, now),
            )
        return self.get_project(project_id)

    @staticmethod
    def _decode_document(row: sqlite3.Row | dict) -> dict[str, Any]:
        document = dict(row)
        document["extracted_assets"] = json.loads(
            document.pop("extracted_assets_json", "[]")
        )
        return document

    def list_projects(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT p.*, COUNT(d.id) AS document_count
                FROM projects p LEFT JOIN documents d ON d.project_id = p.id
                GROUP BY p.id ORDER BY p.updated_at DESC
                """
            ).fetchall()
        return [self._decode_project(row) for row in rows]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
            if row is None:
                return None
            documents = connection.execute(
                "SELECT * FROM documents WHERE project_id = ? ORDER BY created_at",
                (project_id,),
            ).fetchall()
        project = self._decode_project(row)
        project["documents"] = [self._decode_document(item) for item in documents]
        project["document_count"] = len(documents)
        return project

    def update_project_settings(
        self, project_id: str, system_types: list[str], frameworks: list[str], now: str
    ) -> dict[str, Any] | None:
        with self.connect() as connection:
            connection.execute(
                """
                UPDATE projects
                SET system_types_json = ?, frameworks_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (json.dumps(system_types), json.dumps(frameworks), now, project_id),
            )
        return self.get_project(project_id)

    def record_openrouter_consent(self, project_id: str, now: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE projects SET openrouter_consent_at = ?, updated_at = ? WHERE id = ?",
                (now, now, project_id),
            )
        return self.get_project(project_id)

    def delete_project(self, project_id: str) -> bool:
        with self.connect() as connection:
            cursor = connection.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        return cursor.rowcount > 0

    def add_document(self, values: dict[str, Any], now: str) -> dict[str, Any]:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO documents(
                    id, project_id, original_filename, stored_filename, media_type,
                    document_type, size_bytes, extraction_status, extracted_text,
                    extracted_assets_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    values["id"], values["project_id"], values["original_filename"],
                    values["stored_filename"], values["media_type"], values["document_type"],
                    values["size_bytes"], values["extraction_status"],
                    values["extracted_text"], json.dumps(values.get("extracted_assets", [])), now,
                ),
            )
            connection.execute(
                "UPDATE projects SET updated_at = ? WHERE id = ?",
                (now, values["project_id"]),
            )
        return self.get_document(values["project_id"], values["id"])

    def get_document(self, project_id: str, document_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM documents WHERE project_id = ? AND id = ?",
                (project_id, document_id),
            ).fetchone()
        return self._decode_document(row) if row else None

    def get_dfd(self, project_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM dfds WHERE project_id = ?", (project_id,)
            ).fetchone()
        if row is None:
            return None
        record = dict(row)
        return {
            "dfd": json.loads(record["content_json"]),
            "layout": json.loads(record["layout_json"]),
            "created_at": record["created_at"],
            "updated_at": record["updated_at"],
        }

    def save_dfd(self, project_id: str, dfd: dict, layout: dict, now: str, *, pending_change: dict | None = None) -> dict[str, Any]:
        current = self.get_dfd(project_id)
        created_at = current["created_at"] if current else now
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO dfds(
                    project_id, dfd_id, dfd_version, status, content_json, layout_json,
                    created_at, updated_at, approved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    dfd_id = excluded.dfd_id,
                    dfd_version = excluded.dfd_version,
                    status = excluded.status,
                    content_json = excluded.content_json,
                    layout_json = excluded.layout_json,
                    updated_at = excluded.updated_at,
                    approved_at = excluded.approved_at
                """,
                (
                    project_id, dfd["dfd_id"], dfd["dfd_version"], dfd["status"],
                    json.dumps(dfd), json.dumps(layout), created_at, now, dfd.get("approved_at"),
                ),
            )
            connection.execute(
                "UPDATE projects SET updated_at = ? WHERE id = ?", (now, project_id)
            )
            if pending_change is not None:
                connection.execute(
                    """INSERT INTO dfd_changes(project_id, source_dfd_json,
                    source_threat_set_id, strategy, draft_version, status)
                    VALUES (?, ?, ?, ?, ?, 'pending')
                    ON CONFLICT(project_id) DO UPDATE SET
                    source_dfd_json=excluded.source_dfd_json,
                    source_threat_set_id=excluded.source_threat_set_id,
                    strategy=excluded.strategy,
                    draft_version=excluded.draft_version,
                    status='pending', result_threat_set_id=NULL""",
                    (project_id, json.dumps(pending_change["source_dfd"]),
                     pending_change["source_threat_set_id"], pending_change["strategy"],
                     dfd["dfd_version"]),
                )
            if dfd["status"] == "approved":
                connection.execute(
                    """UPDATE dfd_changes SET status='completed'
                    WHERE project_id=? AND draft_version=? AND strategy='keep_existing'""",
                    (project_id, dfd["dfd_version"]),
                )
        return self.get_dfd(project_id)

    def get_dfd_change(self, project_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM dfd_changes WHERE project_id=?", (project_id,)
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["source_dfd"] = json.loads(result.pop("source_dfd_json"))
        return result

    def complete_dfd_change(self, project_id: str, threat_set_id: str | None = None) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE dfd_changes SET status='completed', result_threat_set_id=? WHERE project_id=?",
                (threat_set_id, project_id),
            )

    def save_threat_set(
        self, threat_set: dict, *, expected_approved_at: str | None = None,
        expected_change: dict | None = None,
        excluded_candidates: list[dict] | None = None,
        mapping_attempts: list[dict] | None = None,
    ) -> dict[str, Any]:
        with self.connect() as connection:
            if expected_approved_at is not None:
                current = connection.execute(
                    """
                    SELECT dfd_id, dfd_version, status, approved_at
                    FROM dfds WHERE project_id = ?
                    """,
                    (threat_set["project_id"],),
                ).fetchone()
                if (
                    current is None
                    or current["status"] != "approved"
                    or current["dfd_id"] != threat_set["dfd_id"]
                    or current["dfd_version"] != threat_set["dfd_version"]
                    or current["approved_at"] != expected_approved_at
                ):
                    raise DfdPublicationConflict(
                        "The approved DFD changed during generation; the result was not published"
                    )
            connection.execute(
                """
                INSERT INTO threat_sets(
                    threat_set_id, project_id, dfd_id, dfd_version, provider,
                    model, created_at, content_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    threat_set["threat_set_id"], threat_set["project_id"],
                    threat_set["dfd_id"], threat_set["dfd_version"],
                    threat_set["provider"], threat_set["model"],
                    threat_set["created_at"], json.dumps(threat_set),
                ),
            )
            connection.execute(
                "UPDATE projects SET updated_at = ? WHERE id = ?",
                (threat_set["created_at"], threat_set["project_id"]),
            )
            for candidate in excluded_candidates or []:
                connection.execute(
                    """INSERT INTO excluded_threat_candidates
                    (threat_set_id, candidate_id, reason, content_json) VALUES (?, ?, ?, ?)""",
                    (threat_set["threat_set_id"], candidate["candidate_id"],
                     candidate["reason"], json.dumps(candidate)),
                )
            for index, attempt in enumerate(mapping_attempts or []):
                connection.execute(
                    "INSERT INTO threat_mapping_attempts VALUES (?, ?, ?)",
                    (threat_set["threat_set_id"], index, json.dumps(attempt)),
                )
            if expected_change is not None:
                cursor = connection.execute(
                    """UPDATE dfd_changes SET status='completed', result_threat_set_id=?
                    WHERE project_id=? AND status='pending' AND draft_version=?
                    AND source_threat_set_id=? AND strategy=?""",
                    (threat_set["threat_set_id"], threat_set["project_id"],
                     threat_set["dfd_version"], expected_change["source_threat_set_id"],
                     expected_change["strategy"]),
                )
                if cursor.rowcount != 1:
                    raise DfdPublicationConflict("DFD change choice changed during threat generation")
        result = self.get_threat_set(
            threat_set["project_id"], threat_set["threat_set_id"]
        )
        if result is None:
            raise RuntimeError("Saved threat set could not be reloaded")
        return result

    def list_excluded_candidates(self, threat_set_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT content_json FROM excluded_threat_candidates WHERE threat_set_id=? ORDER BY candidate_id",
                (threat_set_id,),
            ).fetchall()
        return [json.loads(row["content_json"]) for row in rows]

    def list_mapping_attempts(self, threat_set_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT content_json FROM threat_mapping_attempts WHERE threat_set_id=? ORDER BY attempt_index",
                (threat_set_id,),
            ).fetchall()
        return [json.loads(row["content_json"]) for row in rows]

    def _decode_threat_set(self, row: sqlite3.Row, current_dfd: dict | None) -> dict[str, Any]:
        value = json.loads(row["content_json"])
        current = current_dfd["dfd"] if current_dfd else None
        value["stale"] = bool(
            current is None
            or current["dfd_id"] != value["dfd_id"]
            or current["dfd_version"] != value["dfd_version"]
        )
        return value

    def list_threat_sets(self, project_id: str) -> list[dict[str, Any]]:
        current_dfd = self.get_dfd(project_id)
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM threat_sets
                WHERE project_id = ?
                ORDER BY created_at DESC, threat_set_id DESC
                """,
                (project_id,),
            ).fetchall()
        return [self._decode_threat_set(row, current_dfd) for row in rows]

    def get_threat_set(
        self, project_id: str, threat_set_id: str
    ) -> dict[str, Any] | None:
        current_dfd = self.get_dfd(project_id)
        with self.connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM threat_sets
                WHERE project_id = ? AND threat_set_id = ?
                """,
                (project_id, threat_set_id),
            ).fetchone()
        return self._decode_threat_set(row, current_dfd) if row else None

    def replace_threat_set(self, threat_set: dict) -> dict[str, Any]:
        """Replace one reviewed set as a single SQLite transaction."""
        with self.connect() as connection:
            cursor = connection.execute(
                """
                UPDATE threat_sets SET content_json = ?
                WHERE project_id = ? AND threat_set_id = ?
                """,
                (json.dumps(threat_set), threat_set["project_id"], threat_set["threat_set_id"]),
            )
            if cursor.rowcount != 1:
                raise ValueError("Threat set not found")
        result = self.get_threat_set(threat_set["project_id"], threat_set["threat_set_id"])
        if result is None:
            raise RuntimeError("Reviewed threat set could not be reloaded")
        return result

    def record_model_run(
        self,
        *,
        run_id: str,
        project_id: str,
        task: str,
        provider: str,
        model: str,
        status: str,
        error_code: str | None,
        created_at: str,
        completed_at: str,
        latency_ms: float,
        usage: dict[str, int] | None = None,
        call_details: list[dict] | None = None,
        empty_response_count: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO model_runs(
                    id, project_id, task, provider, model, status, error_code,
                    created_at, completed_at, latency_ms, usage_json, call_details_json,
                    empty_response_count, cost_usd
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, project_id, task, provider, model, status,
                    error_code, created_at, completed_at, latency_ms,
                    json.dumps(usage or {}), json.dumps(call_details or []), empty_response_count, cost_usd,
                ),
            )
