# ADR 0013: Resumable technique mapping with candidate exclusions

Status: Accepted

## Context

A mapping response omitted or repeated offered technique verdicts. Rejecting the whole threat run repeated expensive enumeration and retrieval. A published mapping still must account for every offered technique.

## Decision

Use one candidate per mapping request by default. Request a keyed yes/no verdict for every offered technique ID. If the provider rejects the keyed schema, request a fixed-length ordered array and verify each ID at its position. Repair only unresolved IDs, up to two times. A candidate that remains incomplete is stored outside the published threats with its reason. Publication fails when the excluded fraction exceeds the configured limit, default 20 percent. Unknown technique IDs remain a hard validation failure.

Checkpoint successful model stages and candidate retrievals in a local file. A fresh run replaces its checkpoint; resuming requires an explicit request. The checkpoint identity binds the approved DFD content, model, active graph snapshot and manifest, prompt/schema version, batch size, temperature, and selected frameworks. Raw mapping attempts are kept with the published set and evaluation capture. Repair calls use the same provider run recorder as other model stages.

## Consequences

A resumed run skips completed paid stages while preserving the same candidate and evidence inputs. Published threats contain only fully examined mapping decisions. An excluded candidate is reviewable as an unpublished record, and its count appears in set metadata and evaluation output. A changed checkpoint identity requires a fresh run.
