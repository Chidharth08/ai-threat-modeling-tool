# ADR 0024: Draft export for expert review

Status: Accepted (2026-12-06)

Amends the Checkpoint E plan (`plans/005-checkpoint-e-review-export.md`), which allows only
accepted and edited threats in a report.

## Context

The person running the tool is not always the security expert. Generated threats may go to a
domain expert for review, and the operator should not accept or edit threats on that expert's
behalf. Under plan E, an unreviewed set produces an empty report. The full JSON export holds
everything but is hard to read. Both reports also list mapped techniques by bare ID, and they
have no overview of the set.

## Decision

1. **Draft scope.** The PDF and DOCX export endpoints take `scope`, either `reviewed` (the
   default, unchanged plan E behavior) or `draft`. Any other value returns 422. A draft lists
   every threat in the set with its review status. Its title is "Threat model draft for expert
   review", and it states that the threats are AI-generated and have not been reviewed by a
   security expert. Filenames start with `threat-draft-`. The Threats view offers draft
   PDF/DOCX links next to the reviewed ones.
2. **Summary table.** Both scopes open with a table: number, title, target, STRIDE category,
   likelihood × impact, mapped techniques (or "No defensible mapping"), and review status.
   Per-threat details follow.
3. **Named techniques.** Mapped technique IDs appear with their names, such as "T1557
   Adversary-in-the-Middle". The names come from the threat's stored `knowledge_evidence`.
   Mapped IDs must already be in that evidence (mapping validation and review editing enforce
   this), so export still reads persisted data only and makes no graph or provider request. An
   ID without a stored name is shown alone. Supporting evidence is listed once per threat under
   "Supporting knowledge-base entries", one bullet per record.

No model call, review rule, or stored data changes. The reviewed report keeps its inclusion
rule.

## Consequences

A draft can leave the tool before anyone has reviewed it. Its title and disclaimer say so, and
every threat shows its status. Rejected threats appear in a draft, marked as rejected. The
summary table and grouped evidence make both reports longer by about one page for a set of 40
threats.
