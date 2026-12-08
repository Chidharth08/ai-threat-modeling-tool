# PoC specification guide

Status: accepted PoC baseline

These specifications describe a **single-engineer, 2–3 week proof of concept**. They are intentionally feature-oriented: each implementation slice should produce something visible and testable. The original SRS requirements and later scope decisions are recorded in `000-product-scope/requirements.md`, but production-grade mechanics are not prerequisites for the first end-to-end demo.

## How to use these documents

1. Read `000` once to understand the product and success criteria.
2. Use `001` and `002` as small shared contracts while implementing features.
3. Build the feature slices in the order shown below.
4. Use the acceptance checks at the end of each spec as the test/demo checklist.
5. Do not implement items under **Later, not required for the PoC** unless the core path is complete.

## Specifications and plain-language summaries

| Spec | What it says | Why it exists | Used when |
| --- | --- | --- | --- |
| `000-product-scope` | The user problem, complete feature scope, provider choices, and definition of a successful demo. | Prevents accidental scope changes. | Planning and final acceptance. |
| `001-domain-model` | The small set of objects the app stores: project, source document, DFD, threat, mapping, and run. | Gives the UI, API, and database a shared vocabulary. | Designing storage and API payloads. |
| `002-workflow-contract` | The user journey and approval gate from upload through export, including what happens after a DFD edit. | Prevents screens and backend actions from disagreeing. | Implementing routes, buttons, and state checks. |
| `003-dfd-schema` | The JSON shape for an editable DFD and its source evidence. | Makes AI-produced and user-edited diagrams predictable and validatable. | DFD generation, editing, saving, and approval. |
| `004-threat-schema` | The JSON shape for threats, risk, mitigations, mappings, and review state. | Makes model output safe to display and export. | Threat generation, review, and report creation. |
| `005-provider-contract` | One small interface for OpenRouter Qwen DFD generation, DeepSeek threat generation, and optional fallback rules. | Keeps provider-specific code out of features and permits switching models. | Every model call. |
| `006-graphrag-contract` | How Neo4j hybrid search, one-hop expansion, and technique validation work. | Grounds mappings in retrieved ATT&CK/ATLAS/CAPEC/CWE data rather than model memory. | Retrieving evidence and validating mappings. |
| `007-evaluation-methodology` | A lightweight way to evaluate generated threats against three reference systems. | Shows whether the PoC is useful without building a research platform. | Final evaluation report. |
| `008-security-privacy` | Minimum safe handling for uploads, API keys, cloud data, model output, and logs. | Avoids obvious security/privacy mistakes in the demo. | All features, especially upload and provider calls. |
| `009-traceability` | Maps requirements to one of the implementation slices and to a test or demo check. | Shows that simplifying the design did not silently remove scope. | Planning, progress review, and final demo. |

## Recommended feature build order

| Slice | Visible outcome | Main specs |
| --- | --- | --- |
| 1. Project shell and upload | Create/open a project and extract text from PDF, DOCX, Markdown, or text. | `000`, `001`, `008` |
| 2. DFD workspace | Generate, display, edit, validate, save, and explicitly approve a DFD. | `002`, `003`, DFD schema |
| 3. Grounded threat generation | Retrieve graph evidence and produce schema-valid STRIDE threats and mappings. | `004`, `005`, `006`, threat schema |
| 4. Review and export | Accept, reject, or edit threats; filter them; export PDF, DOCX, and JSON. | `002`, `004` |
| 5. Change handling | Offer regenerate all, update affected, or keep existing after an approved DFD changes. | `002` |
| 6. Threat evaluation | Score generated threats against three expert-reviewed golden threat models and report simple metrics. | `005`, `007`, `009` |

## Deliberately deferred engineering

The PoC does not require an event-sourced audit log, immutable historical aggregates, idempotency keys, semantic/canonical hashing, optimistic concurrency, multi-user authorization, distributed workers, statistical significance, or a generic workflow engine. These can be added after the end-to-end path works.
