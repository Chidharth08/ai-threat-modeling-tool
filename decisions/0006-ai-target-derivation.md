# ADR 0006: Derive AI targets from DFD membership

Status: accepted for Checkpoint D  
Date: 2026-11-30

## Context

The threat schema requires an ATLAS mapping decision for an AI target, while
the DFD stores `is_ai_component` directly only on nodes. Threats may also target
data flows and trust boundaries, so the application needs a deterministic rule
that does not delegate this classification to a model.

## Decision

- A node is an AI target when its `is_ai_component` value is true.
- A data flow is an AI target when its source or target node is an AI component.
- A trust boundary is an AI target when any member node is an AI component.

The application derives this value from the approved DFD and rejects model
output that disagrees with it.

## Consequences

Threats involving an AI component through a flow or boundary require an ATLAS
mapping decision even if the model omits or misclassifies the AI context. This
is intentionally conservative and reproducible from stored DFD content.
