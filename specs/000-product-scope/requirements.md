# SRS requirement catalog

This is a reviewable transcription of the functional and nonfunctional requirements in the November 2026 SRS draft. Wording is condensed without dropping behavior. IDs and original tiers remain stable. Later user decisions are recorded rather than silently rewriting the draft.

## Document ingestion

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-ING-01 | Must | Accept one or more design documents in PDF, DOCX, Markdown, and plain text. |
| FR-ING-02 | Must | Let the user declare the system type (web, mobile, PC, embedded, cloud, AI), or infer it and ask for confirmation. |
| FR-ING-03 | Must | Let the user select threat frameworks before generation. |
| FR-ING-04 | Could in draft; now included | Accept architecture/design images in PNG or JPEG format as input. In the PoC they are interpreted by the multimodal DFD-generation model rather than a separate OCR subsystem. |

## DFD generation and approval

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-DFD-01 | Must | Extract processes, data stores, external entities, data flows, and trust boundaries from the documents into a structured DFD. |
| FR-DFD-02 | Must | Link each extracted DFD element to the source text from which it was derived. |
| FR-DFD-03 | Must | Show an editable canvas where the user can add, delete, rename, and reconnect elements and boundaries. |
| FR-DFD-04 | Must | Require explicit user approval of the DFD; do not generate threats before approval. |
| FR-DFD-05 | Should | Flag low-confidence extracted elements. |

## Threat generation

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-THR-01 | Must | Generate STRIDE threats for DFD elements and data flows. |
| FR-THR-02 | Must | Map threats to one or more MITRE ATT&CK techniques when defensible; record an explicit no-mapping decision otherwise. |
| FR-THR-03 | Must | Map threats on AI components to MITRE ATLAS techniques when defensible; record an explicit no-mapping decision otherwise. |
| FR-THR-04 | Must | Retrieve from a knowledge graph of ATT&CK, ATLAS, CAPEC, and CWE, and cite graph nodes used for each threat. |
| FR-THR-05 | Must | Use a multistep workflow: enumerate threats, map techniques, propose mitigations, then self-review. |
| FR-THR-06 | Must | Validate model output against a schema and reject technique IDs absent from the knowledge graph. |
| FR-THR-07 | Should | Offer OWASP Top 10 for LLM Applications as a selectable framework. |

## Human review

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-REV-01 | Must | Let the user accept, reject, or edit each generated threat. |
| FR-REV-02 | Must | Show each threat's rationale, applicable DFD element, and cited knowledge sources. |
| FR-REV-03 | Should | Offer one-by-one and bulk threat review. |

## Outputs

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-OUT-01 | Must | Produce a threat list with a proposed mitigation for every threat. |
| FR-OUT-02 | Must | Score each threat with one likelihood-and-impact risk method. |
| FR-OUT-03 | Must | Export the threat model report as PDF or DOCX. |
| FR-OUT-04 | Should | Allow choice of CVSS, DREAD, or a custom risk scale. |
| FR-OUT-05 | Should | Export DFD and threat model as JSON. |
| FR-OUT-06 | Could | Map mitigations to NIST SP 800-53 or OWASP ASVS controls. |

## Change handling, settings, and persistence

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-CHG-01 | Should | After a post-approval DFD change, offer regenerate all threats, update affected elements only, or keep existing threats. |
| FR-SET-01 | Must | Draft: switch between a local and a cloud model in settings without code changes. Current decision: configure OpenRouter `qwen/qwen3.8-flash` for DFD generation and `deepseek/deepseek-v4.1-flash` for threat generation; local integration is deferred. |
| FR-SET-02 | Should | Save a project and reopen it later. |

## Evaluation

| ID | Tier | Requirement |
| --- | --- | --- |
| FR-EVA-01 | Must | Include a harness that scores generated threats against expert-written golden threat models. |
| FR-EVA-02 | Must | Report recall, precision, invalid technique ID rate, and technique-mapping accuracy. |
| FR-EVA-03 | Must | Cover at least a web application, a mobile application with an API, and an LLM-based application. |
| FR-EVA-04 | Should in draft; deferred by 2026-12-04 user decision | Compare model results. The draft proposed local/cloud comparison, later changed to `openai/gpt-5.4`/DeepSeek. Model comparison is now outside Checkpoint G and the current PoC evaluation scope. |

## Nonfunctional requirements

| ID | Requirement |
| --- | --- |
| NFR-01 | Provisional 20-page document targets: cloud DFD generation within 2 minutes; local within 5 minutes. Confirm after a baseline. Local target is deferred with local inference. |
| NFR-02 | Draft: no document content leaves the machine in local mode; tell the user before sending content in cloud mode. Current implementation uses cloud providers, so the cloud disclosure applies. Preserve the local no-egress condition for future local support. |
| NFR-03 | Malformed model output triggers a retry and never crashes the application. |
| NFR-04 | Every AI-generated item carries its source and rationale. |
| NFR-05 | Treat ingested documents as untrusted; instructions within them cannot change tool behavior. |
| NFR-06 | Keep a repository register of dependency and data-source licenses. |
| NFR-07 | A new user can install and run the tool in under 15 minutes using the README. |

## Original acceptance criteria and current interpretation

1. One uninterrupted demo: upload a sample document, review and approve DFD, generate and review threats, export report.
2. All active Must requirements pass and are traced to a test or demo step. The local-model portion is deferred by explicit user decision, as recorded above.
3. Invalid technique ID rate is zero on all reference systems.
4. Developer proposes recall and precision targets after the baseline run; the mentor agrees them. “By day 8” is a planning marker tied to the original two-week estimate, not a new scope limit.
5. The original local/cloud two-run demo and its later `openai/gpt-5.4`/DeepSeek replacement are deferred by the 2026-12-04 user decision. Checkpoint G evaluates generated threats against the three golden threat models without a two-model comparison.

The original SRS also calls for a single user on a laptop, a versioned JSON schema for DFD and threat records before coding, a provider interface, license tracking, and three pages plus settings. Its out-of-scope list is multiple users, authentication, enterprise integrations, and industrial-control-system-specific methods. Those constraints are included in [spec.md](spec.md).
