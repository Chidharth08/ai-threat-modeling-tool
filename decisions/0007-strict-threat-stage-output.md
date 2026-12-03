# ADR 0007: Use strict JSON Schema for threat-generation stages

Status: accepted for Checkpoint D  
Date: 2026-11-30

## Context

The OpenRouter model repeatedly returned syntactically valid but incorrectly
shaped `technique_map` objects, including `query` and `answer` envelopes instead
of the required `mappings` array. Tool arguments and JSON-object mode did not
reliably enforce the intermediate application schema.

## Decision

Checkpoint D text-only generation stages use OpenRouter structured outputs with
`response_format.type = json_schema`, `strict = true`, provider
`require_parameters = true`, and response healing. A portable structural subset
of the application schema is sent to the provider. The complete application
schema and deterministic identifier checks still validate every returned
object before it can be used or persisted.

Mapping and self-review schemas are generated for each run as objects keyed by
the exact candidate IDs. Every candidate key is required and additional keys
are forbidden. This lets provider-side strict validation prevent missing,
duplicated, or unknown candidates instead of relying on an unconstrained array.

The existing multimodal DFD call remains on its accepted Checkpoint B boundary.

## Consequences

OpenRouter must route threat-stage calls only to endpoints that support the
requested schema parameters. Unsupported endpoints fail clearly instead of
silently ignoring the schema. Provider enforcement reduces malformed envelopes
but does not replace application validation or GraphRAG mapping validation.
