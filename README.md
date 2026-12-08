# AI-assisted threat modeling tool

This repository is the spec-driven home for the application described in `AI_Threat_Modeling_Tool_SRS.docx` (draft v0.1). The source DOCX is currently outside this repository. Its requirements are transcribed in [the product scope catalog](specs/000-product-scope/requirements.md).

The planned application ingests design documents, builds an editable data flow diagram (DFD), requires explicit approval, and then generates, reviews, evaluates, and exports a threat model. The SRS requirements and later scope decisions are recorded in the product scope catalog. The first implementation is deliberately sized as a single-engineer PoC.

## Agreed technical direction

- DeepSeek V4.1 Flash through OpenRouter is the primary threat-generation model; Qwen3.8 Flash drafts the DFD.
- A fallback model is optional and disabled by default.
- Local model support is deferred.
- Neo4j powers GraphRAG using hybrid search, one-hop graph expansion, and deterministic validation.
- A framework mapping may explicitly be `no_defensible_mapping`.
- Threat generation uses an approved DFD version; evaluation scores saved generated threats against golden threat models.

See [the specification guide](specs/README.md) for a plain-language summary of every document and the feature-by-feature build order.

Specifications `000` through `009` are the simplified PoC baseline. The traceability review covers all 39 SRS requirement IDs. Implementation proceeds one approved checkpoint at a time.

## Current implementation

Checkpoints A, B, C, E, and F are complete. Checkpoint D threat generation is
implemented and tuned through ADRs 0013–0023 on live evaluation runs.
Checkpoint G's harness is implemented; the three-system baseline awaits human
adjudication of the provisional golden labels.
[Specification 009](specs/009-traceability/spec.md) records the status and
evidence for each checkpoint.
The current workflow includes:

- local project persistence and safe input for PDF, DOCX, Markdown, text, PNG, and JPEG;
- local Docling conversion for structured PDF/DOCX Markdown, page renders, picture crops, and preview;
- system-type and threat-framework selection;
- explicit OpenRouter cloud-processing acknowledgement;
- structured multimodal DFD generation with configurable `qwen/qwen3.8-flash`;
- authoritative JSON Schema and deterministic evidence/cross-reference validation;
- editable React Flow canvas with nodes, flows, trust boundaries, evidence, and confidence flags;
- explicit DFD approval enforced by the backend.
- pinned ATT&CK 20.1, ATLAS 2026.10, CAPEC 3.9, and CWE 5.0 normalization;
- OpenRouter `openai/text-embedding-3-small` embeddings at 1536 dimensions;
- staged Neo4j snapshots with atomic active-snapshot publication;
- full-text/vector hybrid retrieval with reciprocal-rank fusion and one-hop expansion; and
- deterministic rejection of invented, out-of-evidence, revoked,
  wrong-framework, CAPEC, and CWE technique mappings;
- component-led STRIDE enumeration under a candidate ceiling, a gap check for
  missing threats, and embedding-based near-duplicate removal;
- evidence retrieval that fuses attacker-behavior and scenario searches,
  verbatim-quote technique mapping, mitigation, risk scoring, and model self-review;
- resumable generation checkpoints, so a failed run continues at its first
  unfinished stage;
- `deepseek/deepseek-v4.1-flash` threat generation with high reasoning effort by default and bounded operational retry;
- publication-time DFD approval/version revalidation and atomic threat-set
  persistence; and
- a grounded threat-results view with evidence, mappings, mitigations, risk,
  provider/model identity, and stale-state display;
- individual and bulk accept/reject review, validated edits, optional manual
  CVSS/DREAD/custom risk supplements, and persistent review state;
- filters, historical threat-set selection, PDF and DOCX reviewed reports, a
  draft PDF/DOCX of every threat for expert review, and full threat-set and
  current-DFD JSON downloads;
- a three-choice prompt for post-approval DFD changes, with persisted
  regenerate-all, update-affected, and keep-existing behavior.

PDF and DOCX reports include accepted and edited threats only and show counts
for rejected and unreviewed threats. The draft export (`?scope=draft`,
ADR 0024) lists every threat with its review status, for a reviewer who has not
yet worked through the set. Both open with a summary table and name each mapped
technique. Mapping edits can use only stored cited
evidence IDs or previously validated mapping IDs, and they revalidate those
IDs against the current Neo4j snapshot. Text edits and review decisions do not
need Neo4j. Stale threat sets remain reviewable and exportable with a warning.

After a semantic change to an approved DFD with existing threats, the Save or
Regenerate DFD action asks how to handle those threats. The changed DFD becomes
a draft and must be approved explicitly. For regenerate-all and
update-affected, select **Apply DFD change** after approval. Update-affected
compares the old approved DFD with the new version by element ID and fields,
retains unchanged reviewed threats, omits removed-element threats, and
regenerates affected targets. If the change cannot be isolated safely, it
regenerates all. Keep-existing calls no model and keeps the old set stale.
Failed application leaves the old set accessible and the choice ready to retry.

Runtime graph access is
application-read-only: Neo4j Community Edition
cannot enforce a database reader role, so its configured runtime user still has
Community Edition's implied administrator permissions.

### Neo4j and knowledge import

Checkpoint C targets a local Neo4j Community Edition instance. Configure the
`NEO4J_*`, `OPENROUTER_EMBEDDING_*`, and `KNOWLEDGE_*` values documented in
`.env.example`. Import and runtime usernames are separate configuration values
for operational clarity only; Community Edition cannot enforce different graph
permissions between them.

Obtain the four exact source artifacts listed in
`plans/003-checkpoint-c-graph-knowledge.md`. Keep them outside Git. The ATLAS
input must be the ATLAS-only `stix-atlas.json`, not the combined ATLAS plus
Enterprise ATT&CK export.

The manual importer is a Python module with an `import` subcommand and four
local file arguments. It parses all sources, embeds normalized records, creates
or verifies Neo4j schema/indexes, stages a complete snapshot, validates it,
atomically publishes it, and prints the completed manifest as JSON. A failed
import does not replace the previous active snapshot.

The full-text and vector indexes contain only `CurrentKnowledgeRecord` nodes.
Older snapshots remain in Neo4j for provenance but cannot enter current
retrieval or mapping validation.

### Install and build

From PowerShell in the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
npm --prefix frontend install
npm --prefix frontend run build
```

Copy `.env.example` to `.env` and replace the placeholder key:

```powershell
Copy-Item .env.example .env
```

The backend automatically loads the repository-root `.env` during startup. Existing shell variables take precedence over values in the file. Restart the backend after changing `.env`.

OpenRouter calls have a 75-second per-attempt timeout and one application-controlled retry after a short delay. DFD generation has a four-minute browser deadline. Multistage threat generation has a sixteen-minute browser deadline to cover bounded stage retries. Automatic threat fallback is disabled by default. A browser timeout does not cancel synchronous server work; refresh the project before retrying because the server may still save a valid result. You can adjust the provider timeout, output-token ceiling, per-operation cost ceiling, model prices, and retry delay through the documented `OPENROUTER_*` and `PROVIDER_RETRY_DELAY_SECONDS` settings in `.env`.

You can alternatively set `OPENROUTER_API_KEY`, `OPENROUTER_MODEL` (threats), and `OPENROUTER_DFD_MODEL` directly in the PowerShell session that starts Uvicorn. Set `OPENROUTER_FALLBACK_MODEL` only if you want a distinct operational threat fallback.

The DFD workflow sends structured document text, selected Docling visuals, and direct PNG/JPEG uploads through OpenRouter only after the user acknowledges the cloud disclosure inside the project. Threat generation sends the approved DFD and retrieved public knowledge evidence through the same acknowledged gateway. Use synthetic, public, or explicitly approved non-sensitive inputs.

PDF and DOCX uploads are converted locally with Docling. For PDFs, the application stores 144-DPI page renders and detected picture crops, then sends picture crops—or a page render when no picture was detected—alongside the structured Markdown during DFD generation. Docling remote services, external plugins, and picture-description calls are disabled. The first PDF conversion downloads local model artifacts from Hugging Face and can take several minutes on CPU; later conversions reuse the local cache. Existing documents uploaded before this integration must be uploaded again to receive Docling assets.

The default extraction limits are 20 pages, 12 generated image assets, 12 MiB of generated image bytes, and 300 seconds. They are configurable with the `DOCLING_*` settings shown in `.env.example`.

### Run locally

```powershell
.\.venv\Scripts\python.exe -m uvicorn --app-dir backend app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir backend
```

Keep `--reload-dir backend` in the development command. Watching the repository root also watches `.venv`; large Docling/SciPy packages can update cache or generated files there and trigger unwanted Uvicorn reloads.

Open `http://127.0.0.1:8000`. For frontend development, `npm --prefix frontend run dev` rebuilds on file changes. Local project data is stored under `.data/` and is ignored by Git.

The Checkpoint D mapping diagnostics live in `backend/utils/`; they are not
loaded by the running API. See [the adjudication guide](docs/checkpoint-d-mapping-adjudication.md)
for their commands. Their local scenarios and model responses stay under the
ignored `.data/` directory.

### Checkpoint G evaluation workflow

The three reference designs and golden files are under
`evaluation/golden_dataset/systems/`. Their technique labels are provisional
until a knowledgeable human reviews them. The web, mobile/API, and LLM systems
are intended as held-out `test` cases; use a separate `dev` case for tuning.
For evaluation runs, add `EVALUATION_CAPTURE_DIR=.data/evaluation-captures`
to `.env` and restart the backend. Capture files contain mapping IDs and stage
usage metadata outside the published threat schema. They are local ignored
artifacts. Export the threat-set JSON immediately after generation, before
editing its threats.

For the web system, `backend/utils/golden_web_import.py` stores the golden DFD
as an approved project, runs generation, and writes the run and a target
alignment under `.data/evaluation/web_ephemeral_browser/` (a paid run):

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m utils.golden_web_import
```

Otherwise, after uploading a reference `design_doc.md`, reviewing and approving
its DFD, and generating threats, join the exported threat set with its capture:

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m app.evaluation_cli prepare-run `
  --threat-set .data\evaluation\web-threat-set.json `
  --capture .data\evaluation-captures\THREAT_SET_ID.json `
  --system-id web-ephemeral-browser --split test `
  --output .data\evaluation\web-run.json
```

Create a target-alignment JSON file whose keys are generated DFD target IDs and
whose values are lists of corresponding golden DFD target IDs, for example
`{"generated-api-id":["api"]}`. Include every generated threat target; use
an empty list when no golden target corresponds. Inspect the alignment by hand.
The separate match command embeds titles/scenarios, ranks only overlapping
targets, and asks `anthropic/claude-haiku-5.5` to judge at most three golden
candidates per generated threat. It makes paid OpenRouter calls:

```powershell
.\.venv\Scripts\python.exe -m app.evaluation_cli match `
  --golden evaluation\golden_dataset\systems\web_ephemeral_browser\golden.json `
  --run .data\evaluation\web-run.json `
  --target-map .data\evaluation\web-target-map.json `
  --proposals-output .data\evaluation\web-proposals.json `
  --draft-output .data\evaluation\web-final.json --allow-live
```

Review the draft match file, override incorrect golden IDs, mark semantic
duplicates with `duplicate_of`, and fill its `reviewer` field. Judge proposals
do not become final scores automatically. Export active technique IDs from the
same published Neo4j snapshot used for generation:

```powershell
.\.venv\Scripts\python.exe -m app.evaluation_cli snapshot-ids `
  --output .data\evaluation\active-ids.json
```

Create a suite JSON with `active_ids` and `cases`, where each case has paths for
`golden`, `run`, `final`, and optionally `proposals`, relative to the suite file.
Then score offline with `app.evaluation_cli score --suite ... --json-output ...
--markdown-output ...`. Scoring makes no model or graph call and returns a
nonzero exit code when the published zero-invalid-ID gate fails. Keep fallback
runs in separate per-run results; the primary-model test aggregate excludes them.
The report distinguishes retrieval recall@12, judge accuracy, mapping accuracy,
raw proposed invalid IDs, and published invalid IDs. Mobile-only ATT&CK labels
absent from the Enterprise-only graph are shown as unsupported rather than
silently scored as mapper failures.

### Validate the completed checkpoints

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend audit
```
