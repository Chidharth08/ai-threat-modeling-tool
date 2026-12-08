import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";

import App, { api, DFD_GENERATION_TIMEOUT_MS, ThreatSetPanel } from "./App";
import { ThreatSet } from "./types";

test("shows project creation and every supported input type", () => {
  const markup = renderToStaticMarkup(<App />);
  assert.match(markup, /Threat Modeling Workspace/i);
  assert.match(markup, /Checkpoint E/i);
  assert.match(markup, /review, and export grounded threats/i);
  assert.match(markup, /Create project/i);
  assert.match(markup, /PDF, DOCX, Markdown, text, PNG, and JPEG/i);
});

test("threat results show risk, mitigation, evidence, and no-mapping decisions", () => {
  const threatSet: ThreatSet = {
    schema_version: "0.2.0",
    threat_set_id: "set-1",
    project_id: "project-1",
    dfd_id: "dfd-1",
    dfd_version: 1,
    provider: "openrouter",
    model: "deepseek/deepseek-v4.1-flash",
    created_at: "2026-11-30T10:00:00Z",
    frameworks: ["stride", "mitre_attack"],
    excluded_count: 1,
    stale: false,
    threats: [{
      threat_id: "threat-1",
      target_type: "process",
      target_id: "process-1",
      is_ai_target: false,
      origin: "generated",
      stride_category: "spoofing",
      title: "Spoofed caller",
      scenario: "An attacker impersonates a caller.",
      impact: "Unauthorized access.",
      rationale: "The process accepts external calls.",
      mitigations: ["Require strong caller authentication."],
      risk: { likelihood: 2, impact: 4, score: 8, rationale: "Material exposure." },
      knowledge_evidence: [{ dataset: "capec", external_id: "CAPEC-100", name: "Example pattern" }],
      mapping_decisions: [{
        framework: "mitre_attack",
        status: "no_defensible_mapping",
        technique_ids: [],
        reason: "No supplied technique is defensible.",
      }],
      review_status: "unreviewed",
    }],
  };
  const markup = renderToStaticMarkup(
    <ThreatSetPanel
      threatSets={[threatSet]}
      dfd={null}
      busy={false}
      canGenerate={false}
      onGenerate={() => undefined}
      projectId="project-1"
      onReview={async () => undefined}
    />,
  );
  assert.match(markup, /Risk 8\/25/i);
  assert.match(markup, /Require strong caller authentication/i);
  assert.match(markup, /CAPEC-100/i);
  assert.match(markup, /No defensible mapping/i);
  assert.match(markup, /Excluded incomplete candidates: 1/i);
  assert.match(markup, /Accept selected/i);
  assert.match(markup, /Download PDF/i);
  assert.match(markup, /Download DOCX/i);
  assert.match(markup, /Draft for expert review/i);
  assert.match(markup, /export\.docx\?scope=draft/);
  assert.match(markup, /export\.pdf\?scope=draft/);
  assert.match(markup, /Threat JSON/i);
  assert.match(markup, /DFD JSON/i);
});

test("API helper aborts a request at its deadline with a clear message", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () =>
        reject(new DOMException("aborted", "AbortError")),
      );
    })) as typeof fetch;

  await assert.rejects(api("/slow", undefined, 5), /timed out/i);
  globalThis.fetch = originalFetch;
});

test("DFD generation deadline covers two bounded provider attempts", () => {
  assert.equal(DFD_GENERATION_TIMEOUT_MS, 240_000);
  assert.ok(DFD_GENERATION_TIMEOUT_MS > 2 * 75_000 + 2_000);
});
