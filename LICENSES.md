# Dependency and data-source license register

Status: maintained for the proof of concept  
Last reviewed: 2026-12-04

This register covers direct application dependencies and imported security
knowledge sources. Exact versions are pinned in `backend/requirements*.txt`
and `frontend/package-lock.json`. Transitive packages retain their upstream
licenses and notices.

## Security knowledge sources

| Source | Pinned release | License / terms | Required handling |
| --- | --- | --- | --- |
| MITRE ATT&CK Enterprise | 20.1, STIX 2.1 | [MITRE ATT&CK license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt) | Preserve MITRE copyright and permission notice with redistributed copies. |
| MITRE ATLAS | 2026.10 / format 6.1.0, ATLAS-only `stix-atlas.json` | [Apache License 2.0](https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE) | Preserve license and applicable notices. |
| MITRE CAPEC | 3.9 Comprehensive Dictionary XML | [CAPEC Terms of Use](https://capec.mitre.org/about/termsofuse.html) | Preserve MITRE copyright designation and license with copies. |
| MITRE CWE | 5.0 Comprehensive Dictionary XML | [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) | Preserve MITRE copyright designation and license with copies. |

Downloaded catalogs and generated graph data are runtime artifacts and are not
committed to this repository.

## Evaluation reference systems

The versioned `evaluation/golden_dataset/` copy includes its own `LICENSES.md`
with source attribution. Its web design and threat text derive from the OWASP
Threat Model Library (MIT); the mobile DFD derives from the OWASP Threat Model
Cookbook (model content CC BY 4.0); and the LLM system and remaining threat
prose were authored for this dataset. ATT&CK and ATLAS reference ID snapshots
carry their respective MITRE terms. The technique labels are marked as needing
human review and are not represented as expert-adjudicated ground truth.

## Direct Python dependencies

| Package | License |
| --- | --- |
| FastAPI | MIT |
| Docling | MIT; separately downloaded models may have their own licenses |
| HTTPX | BSD-3-Clause |
| jsonschema | MIT |
| Neo4j Python Driver | Apache-2.0 |
| python-multipart | Apache-2.0 |
| python-dotenv | BSD-3-Clause |
| Uvicorn | BSD-3-Clause |
| python-docx | MIT |
| ReportLab | BSD-style license |
| pypdf | BSD-3-Clause |
| pytest | MIT |

## Direct frontend and build dependencies

| Package | License |
| --- | --- |
| React | MIT |
| React DOM | MIT |
| React Flow / `@xyflow/react` | MIT |
| ELK / `elkjs` | EPL-2.0 OR GPL-3.0-or-later |
| esbuild | MIT |
| TypeScript | Apache-2.0 |
| React TypeScript declaration packages | MIT |

Before distribution, generated third-party notices should be compared with the
resolved Python environment and `frontend/package-lock.json` so newly introduced
transitive packages are not missed.
