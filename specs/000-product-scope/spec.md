# Product scope

Status: accepted PoC baseline  
Related requirements: all IDs in [requirements.md](requirements.md)

## What this document is for

This document fixes **what the application demonstrates**. It does not prescribe production architecture. Use it to reject accidental feature removal or unrelated feature additions.

## Product goal

Build a local, single-user web application that turns a software-design document into an editable data-flow diagram (DFD), requires the user to approve that DFD, generates grounded threats, lets the user review them, and exports a threat-model report.

The complete product journey remains:

1. Create or reopen a project.
2. Upload PDF, DOCX, Markdown, plain text, PNG, or JPEG design documents.
3. Extract text and generate an evidence-linked DFD.
4. Edit and explicitly approve the DFD.
5. Retrieve security knowledge from Neo4j.
6. Generate STRIDE threats, mitigations, risk ratings, and ATT&CK mappings; include ATLAS for AI components.
7. Accept, reject, or edit threats.
8. Export results and reopen them later.
9. After a DFD change, choose regenerate all, update affected elements, or keep existing threats.
10. Compare `openai/gpt-5.4` and DeepSeek results on the same approved DFD.

## Fixed technology decisions

- Primary generation model: OpenRouter `openai/gpt-5.4`.
- Fallback and comparison model: OpenRouter `deepseek/deepseek-v4.1-flash-1017`.
- Local/Ollama models are deferred.
- GraphRAG store: Neo4j.
- Retrieval: hybrid lexical/vector search plus one-hop graph expansion.
- Mappings are deterministically checked against retrieved graph records.
- `no_defensible_mapping` is a valid mapping result.

## PoC success criteria

The PoC succeeds when a developer can give one uninterrupted demonstration that:

- processes a representative design document;
- produces an editable DFD with source references;
- accepts architecture/design images as first-class inputs;
- blocks threat generation until explicit DFD approval;
- generates and displays schema-valid threats;
- never accepts an invented ATT&CK or ATLAS identifier;
- supports human review and export;
- persists the project across a restart;
- demonstrates all three DFD-change choices; and
- produces a simple side-by-side `openai/gpt-5.4`/DeepSeek comparison.

Three reference systems—web, mobile plus API, and LLM-based—are used for evaluation. They do not all need polished UI demos.

## Scope interpretation

The original Must/Should/Could labels remain in [requirements.md](requirements.md). They guide implementation order, not product deletion. A feature may use a deliberately simple PoC implementation. For example, persistence can use one local database, the reviewed report exports as both PDF and DOCX by the 2026-12-03 user decision, and “update affected” can use a conservative element-ID diff instead of a semantic dependency engine.

## Out of scope for the first PoC

- Multi-user accounts, roles, collaboration, or public hosting.
- Local model integration.
- Enterprise compliance claims.
- Production scaling, queues, high availability, or distributed processing.
- Perfect automatic DFDs or fully autonomous threat-model approval.
- Production-grade audit/event history.

## Acceptance checks

- A direct request to generate threats for a draft DFD is rejected.
- An AI component causes ATLAS mapping to be requested in addition to ATT&CK.
- A valid `no_defensible_mapping` result is displayed without being treated as a failure.
- Both configured models can be selected through the same application workflow.
