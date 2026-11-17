import json
import sqlite3
from pathlib import Path
from typing import Any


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
                """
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

    def save_dfd(self, project_id: str, dfd: dict, layout: dict, now: str) -> dict[str, Any]:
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
        return self.get_dfd(project_id)
