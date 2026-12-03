import type { Threat } from "./types";

export type ThreatFilters = { status: string; stride: string; target: string; minRisk: number; maxRisk?: number };

export function filterThreats(threats: Threat[], filters: ThreatFilters): Threat[] {
  return threats.filter((threat) =>
    (!filters.status || threat.review_status === filters.status) &&
    (!filters.stride || threat.stride_category === filters.stride) &&
    (!filters.target || threat.target_id === filters.target) &&
    threat.risk.score >= filters.minRisk &&
    (filters.maxRisk === undefined || threat.risk.score <= filters.maxRisk),
  );
}

export function reviewCounts(threats: Threat[]) {
  return {
    accepted: threats.filter((item) => item.review_status === "accepted").length,
    edited: threats.filter((item) => item.review_status === "edited").length,
    rejected: threats.filter((item) => item.review_status === "rejected").length,
    unreviewed: threats.filter((item) => item.review_status === "unreviewed").length,
  };
}

export function eligibleMappingIds(threat: Threat, framework: "mitre_attack" | "mitre_atlas"): string[] {
  const dataset = framework === "mitre_attack" ? "attack" : "atlas";
  return Array.from(new Set([
    ...threat.knowledge_evidence.filter((item) => item.dataset === dataset).map((item) => item.external_id),
    ...threat.mapping_decisions.filter((item) => item.framework === framework).flatMap((item) => item.technique_ids),
  ])).sort();
}
