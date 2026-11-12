# AI-assisted threat modeling tool

This repository is the spec-driven home for the application described in `AI_Threat_Modeling_Tool_SRS.docx` (draft v0.1). The source DOCX is currently outside this repository. Its requirements are transcribed in [the product scope catalog](specs/000-product-scope/requirements.md).

The planned application ingests design documents, builds an editable data flow diagram (DFD), requires explicit approval, and then generates, reviews, evaluates, and exports a threat model. The full SRS feature scope remains in force. The first implementation is deliberately sized as a single-engineer PoC.

## Agreed technical direction

- Gemini 3.8 Flash free tier is the primary model.
- DeepSeek V4.1 Flash through OpenRouter is the operational fallback and independent comparison model.
- Local model support is deferred.
- Neo4j powers GraphRAG using hybrid search, one-hop graph expansion, and deterministic validation.
- A framework mapping may explicitly be `no_defensible_mapping`.
- Threat generation and model comparison use the same approved DFD version.

See [the specification guide](specs/README.md) for a plain-language summary of every document and the feature-by-feature build order.

Specifications `000` through `009` are the simplified PoC baseline. The traceability review covers all 39 SRS requirement IDs. Implementation proceeds one approved checkpoint at a time.

## Current implementation

Checkpoint A is implemented: local project persistence and safe design-document input for PDF, DOCX, Markdown, text, PNG, and JPEG. Text-bearing formats are extracted locally. Images are stored and previewed with `pending_vision` status for multimodal interpretation in the DFD checkpoint.

### Install and build

From PowerShell in the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
npm --prefix frontend install
npm --prefix frontend run build
```

### Run locally

```powershell
.\.venv\Scripts\python.exe -m uvicorn --app-dir backend app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000`. For frontend development, `npm --prefix frontend run dev` rebuilds on file changes. Local project data is stored under `.data/` and is ignored by Git.

### Validate Checkpoint A

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
```
