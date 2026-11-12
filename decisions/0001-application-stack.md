# ADR 0001: PoC application stack

Status: accepted for Checkpoint A  
Date: 2026-11-12

## Decision

Use a monorepo with:

- Python 3.11 and FastAPI for the backend API;
- Python `sqlite3` for the local application database;
- React and TypeScript with esbuild for the frontend bundle;
- local generated-ID file storage under `.data/`;
- pytest for backend tests and Node's built-in test runner for the frontend smoke test;
- Neo4j as a separate service beginning in Checkpoint C; and
- React Flow beginning in Checkpoint B.

## Rationale

The stack supports rapid local development, structured Python AI/data integrations, an interactive future DFD canvas, and minimal infrastructure. Standard-library SQLite avoids adding an ORM before the domain needs one. Esbuild and Node's built-in test runner keep the frontend toolchain compatible with the available Node 20 runtime and avoid vulnerable development-server dependencies found during Checkpoint A validation.

## Consequences

The PoC is single-process and single-user. Schema changes use a small startup initializer until migrations become necessary. Neo4j data is not mixed into SQLite. Provider adapters remain backend-only.
