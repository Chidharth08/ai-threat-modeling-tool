export type SystemType = "web" | "mobile" | "pc" | "embedded" | "cloud" | "ai";
export type Framework = "stride" | "mitre_attack" | "mitre_atlas" | "owasp_llm_top_10";
export type NodeKind = "process" | "data_store" | "external_entity";
export type Confidence = "low" | "medium" | "high" | "not_applicable";

export type Evidence = {
  document_id: string;
  locator: string;
  quote?: string;
};

export type Provenance = {
  origin: "ai_extracted" | "user_added";
  rationale: string;
  evidence: Evidence[];
  confidence: Confidence;
};

export type DFDNode = {
  id: string;
  kind: NodeKind;
  name: string;
  description: string;
  is_ai_component: boolean;
  provenance: Provenance;
};

export type DataFlow = {
  id: string;
  name: string;
  description: string;
  source_node_id: string;
  target_node_id: string;
  data_items: string[];
  protocol?: string;
  provenance: Provenance;
};

export type TrustBoundary = {
  id: string;
  name: string;
  description: string;
  member_node_ids: string[];
  provenance: Provenance;
};

export type DFD = {
  schema_version: "0.2.0";
  project_id: string;
  dfd_id: string;
  dfd_version: number;
  status: "draft" | "approved";
  approved_at?: string;
  title: string;
  system_types: SystemType[];
  source_documents: Array<{ document_id: string; filename: string; media_type: string }>;
  nodes: DFDNode[];
  data_flows: DataFlow[];
  trust_boundaries: TrustBoundary[];
  assumptions: string[];
};

export type CanvasLayout = {
  positions: Record<string, { x: number; y: number }>;
  edge_routes?: Record<string, {
    points: Array<{ x: number; y: number }>;
    label?: { x: number; y: number };
  }>;
};

export type DFDRecord = {
  dfd: DFD;
  layout: CanvasLayout;
  created_at?: string;
  updated_at?: string;
  provider?: string;
  model?: string;
};

export type DfdChangeStrategy = "regenerate_all" | "update_affected" | "keep_existing";
export type DfdChange = {
  source_threat_set_id: string;
  strategy: DfdChangeStrategy;
  draft_version: number;
  status: "pending" | "completed";
  result_threat_set_id: string | null;
  source_dfd_version: number;
  added: string[];
  changed: string[];
  removed: string[];
  full_reason: string | null;
};

export type DocumentRecord = {
  id: string;
  original_filename: string;
  media_type: string;
  document_type: string;
  size_bytes: number;
  extraction_status: "extracted" | "pending_vision";
  text_excerpt: string;
  preview_available: boolean;
  extracted_assets: Array<{
    asset_index: number;
    kind: "page" | "picture";
    page_number: number | null;
    media_type: string;
    size_bytes: number;
    include_in_model: boolean;
  }>;
};

export type ProjectSummary = {
  id: string;
  name: string;
  document_count: number;
  updated_at: string;
  system_types: SystemType[];
  frameworks: Framework[];
};

export type Project = ProjectSummary & {
  documents: DocumentRecord[];
  openrouter_consent_acknowledged: boolean;
};

export type MappingDecision = {
  framework: "mitre_attack" | "mitre_atlas";
  status: "mapped" | "no_defensible_mapping";
  technique_ids: string[];
  reason: string;
};

export type Threat = {
  threat_id: string;
  target_type: NodeKind | "data_flow" | "trust_boundary";
  target_id: string;
  is_ai_target: boolean;
  origin: "generated" | "retained";
  stride_category: "spoofing" | "tampering" | "repudiation" | "information_disclosure" | "denial_of_service" | "elevation_of_privilege";
  title: string;
  scenario: string;
  impact: string;
  rationale: string;
  mitigations: string[];
  risk: { likelihood: number; impact: number; score: number; rationale: string };
  knowledge_evidence: Array<{ dataset: "attack" | "atlas" | "capec" | "cwe"; external_id: string; name: string }>;
  mapping_decisions: MappingDecision[];
  review_status: "unreviewed" | "accepted" | "rejected" | "edited";
  review_notes?: string;
  extensions?: { risk_assessment?: RiskAssessment | null; possible_duplicate?: boolean };
};

export type RiskAssessment =
  | { method: "cvss"; score: number }
  | { method: "dread"; factors: { damage: number; reproducibility: number; exploitability: number; affected_users: number; discoverability: number }; mean?: number }
  | { method: "custom"; label: string; value: number };

export type ThreatReviewRequest = {
  threat_ids: string[];
  decision: "accepted" | "rejected" | "edited";
  notes?: string;
  edited_threat?: Partial<Pick<Threat, "title" | "scenario" | "impact" | "rationale" | "mitigations" | "risk" | "mapping_decisions" | "extensions">>;
};

export type ThreatSet = {
  schema_version: "0.2.0";
  threat_set_id: string;
  project_id: string;
  dfd_id: string;
  dfd_version: number;
  provider: "openrouter";
  model: string;
  created_at: string;
  frameworks: Framework[];
  excluded_count?: number;
  enumeration_exclusion_rate?: number;
  mapping_exclusion_rate?: number;
  empty_response_rate?: number | null;
  run_cost_usd?: number;
  run_cost_estimated?: boolean;
  run_cost_ceiling_usd?: number;
  stage_settings?: Record<string, { reasoning_effort: string; max_tokens: number }>;
  stale: boolean;
  threats: Threat[];
};
