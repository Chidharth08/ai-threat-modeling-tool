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
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_documents_project
                    ON documents(project_id);
                """
            )

    def create_project(self, project_id: str, name: str, now: str) -> dict[str, Any]:
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO projects(id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (project_id, name, now, now),
            )
        return self.get_project(project_id)

    def list_projects(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT p.*, COUNT(d.id) AS document_count
                FROM projects p LEFT JOIN documents d ON d.project_id = p.id
                GROUP BY p.id ORDER BY p.updated_at DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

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
        project = dict(row)
        project["documents"] = [dict(item) for item in documents]
        project["document_count"] = len(documents)
        return project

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
                    document_type, size_bytes, extraction_status, extracted_text, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    values["id"], values["project_id"], values["original_filename"],
                    values["stored_filename"], values["media_type"], values["document_type"],
                    values["size_bytes"], values["extraction_status"],
                    values["extracted_text"], now,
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
        return dict(row) if row else None
