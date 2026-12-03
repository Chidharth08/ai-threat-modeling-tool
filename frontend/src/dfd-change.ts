import type { DFD, ThreatSet } from "./types";

function semanticDfd(dfd: DFD): string {
  const { status: _status, approved_at: _approvedAt, dfd_version: _version, ...content } = dfd;
  return JSON.stringify(content);
}

export function requiresDfdChangeChoice(
  saved: DFD | null, edited: DFD | null, threatSets: ThreatSet[], action: "save" | "generate",
): boolean {
  return Boolean(saved?.status === "approved" && threatSets.length > 0 &&
    (action === "generate" || (edited && semanticDfd(edited) !== semanticDfd(saved))));
}
