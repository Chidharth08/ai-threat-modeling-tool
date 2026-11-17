# ADR 0004: ELK geometry for the DFD canvas

Status: accepted

## Context

The fixed three-column canvas placed unrelated nodes together, used fixed-size trust boundaries, and left React Flow to draw overlapping edge labels and paths. The DFD includes directed cycles, grouped nodes, and flows crossing group boundaries.

## Decision

- Use ELK.js layered left-to-right layout for newly generated drafts and analyst-requested re-layout.
- Persist node positions and ELK orthogonal edge routes as canvas geometry separate from the semantic DFD.
- Derive each trust-boundary rectangle from its current member-node positions and render it behind nodes and edges.
- Preserve stored manual positions on reopen. Moving a node invalidates only routes connected to that node; React Flow supplies a temporary smooth-step route until re-layout.
- Fit new layouts with padding and provide an explicit fit control. Re-layout never edits DFD content or lifecycle fields.

## Consequences

ELK adds a frontend dependency and asynchronous layout step after generation. The backend accepts and validates optional route geometry but continues to treat semantic content as authoritative. Layout-only saves preserve approval status and version through the existing semantic comparison.
