import { FormEvent, useEffect, useState } from "react";

import DFDCanvas from "./DFDCanvas";
import { layoutDfd } from "./dfd-layout";
import { requiresDfdChangeChoice } from "./dfd-change";
import {
  CanvasLayout,
  DFD,
  DFDRecord,
  DfdChange,
  DfdChangeStrategy,
  DocumentRecord,
  Framework,
  Project,
  ProjectSummary,
  RiskAssessment,
  SystemType,
  Threat,
  ThreatReviewRequest,
  ThreatSet,
} from "./types";
import { eligibleMappingIds, filterThreats, reviewCounts } from "./threat-review";

export const DFD_GENERATION_TIMEOUT_MS = 240_000;
export const THREAT_GENERATION_TIMEOUT_MS = 960_000;

const SYSTEM_TYPES: Array<{ value: SystemType; label: string }> = [
  { value: "web", label: "Web" },
  { value: "mobile", label: "Mobile" },
  { value: "pc", label: "PC" },
  { value: "embedded", label: "Embedded" },
  { value: "cloud", label: "Cloud" },
  { value: "ai", label: "AI" },
];

const FRAMEWORKS: Array<{ value: Framework; label: string; required?: boolean }> = [
  { value: "stride", label: "STRIDE", required: true },
  { value: "mitre_attack", label: "MITRE ATT&CK", required: true },
  { value: "mitre_atlas", label: "MITRE ATLAS" },
  { value: "owasp_llm_top_10", label: "OWASP LLM Top 10" },
];

export async function api<T>(
  path: string,
  options?: RequestInit,
  timeoutMs = 30_000,
): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(path, { ...options, signal: controller.signal });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.detail || `Request failed (${response.status})`);
    }
    if (response.status === 204) return undefined as T;
    return response.json() as Promise<T>;
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new Error("Request timed out in the browser. The server may still finish the operation; refresh the project before retrying.");
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

export default function App() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selected, setSelected] = useState<Project | null>(null);
  const [dfdRecord, setDfdRecord] = useState<DFDRecord | null>(null);
  const [savedDfd, setSavedDfd] = useState<DFD | null>(null);
  const [dfdChange, setDfdChange] = useState<DfdChange | null>(null);
  const [changeDialog, setChangeDialog] = useState<"save" | "generate" | null>(null);
  const [threatSets, setThreatSets] = useState<ThreatSet[]>([]);
  const [name, setName] = useState("");
  const [systemTypes, setSystemTypes] = useState<SystemType[]>([]);
  const [frameworks, setFrameworks] = useState<Framework[]>(["stride", "mitre_attack"]);
  const [activeTab, setActiveTab] = useState<"documents" | "dfd" | "threats">("documents");
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const loadProjects = async () => {
    try {
      setProjects(await api<ProjectSummary[]>("/api/projects"));
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not load projects");
    }
  };

  useEffect(() => {
    void loadProjects();
  }, []);

  const useProject = (project: Project) => {
    setSelected(project);
    setSystemTypes(project.system_types);
    setFrameworks(
      project.frameworks.length ? project.frameworks : ["stride", "mitre_attack"],
    );
  };

  const loadDfd = async (projectId: string) => {
    const response = await fetch(`/api/projects/${projectId}/dfd`);
    if (response.status === 404) {
      setDfdRecord(null);
      setSavedDfd(null);
      setDfdChange(null);
      return;
    }
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.detail || "Could not load DFD");
    }
    const record: DFDRecord = await response.json();
    setDfdRecord(record);
    setSavedDfd(structuredClone(record.dfd));
    setDfdChange(await api<DfdChange | null>(`/api/projects/${projectId}/dfd/change`));
    setDirty(false);
  };

  const loadThreats = async (projectId: string) => {
    setThreatSets(await api<ThreatSet[]>(`/api/projects/${projectId}/threats`));
  };

  const openProject = async (projectId: string) => {
    setMessage(null);
    try {
      const project = await api<Project>(`/api/projects/${projectId}`);
      useProject(project);
      await loadDfd(projectId);
      await loadThreats(projectId);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not open project");
    }
  };

  const refreshSelected = async () => {
    if (!selected) return;
    useProject(await api<Project>(`/api/projects/${selected.id}`));
  };

  const createProject = async (event: FormEvent) => {
    event.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setMessage(null);
    try {
      const project = await api<Project>("/api/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: name.trim() }),
      });
      setName("");
      useProject(project);
      setDfdRecord(null);
      setThreatSets([]);
      setActiveTab("documents");
      await loadProjects();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not create project");
    } finally {
      setBusy(false);
    }
  };

  const upload = async (file: File) => {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    const data = new FormData();
    data.append("file", file);
    try {
      await api<DocumentRecord>(
        `/api/projects/${selected.id}/documents`,
        { method: "POST", body: data },
        330_000,
      );
      await refreshSelected();
      await loadProjects();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  };

  const saveSettings = async () => {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const project = await api<Project>(`/api/projects/${selected.id}/settings`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ system_types: systemTypes, frameworks }),
      });
      useProject(project);
      setMessage("System types and frameworks saved.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not save settings");
    } finally {
      setBusy(false);
    }
  };

  const acknowledgeOpenRouter = async () => {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const project = await api<Project>(`/api/projects/${selected.id}/cloud-consent`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "openrouter", acknowledged: true }),
      });
      useProject(project);
      setMessage("OpenRouter cloud processing acknowledged for this project.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not record acknowledgement");
    } finally {
      setBusy(false);
    }
  };

  const requiresChangeChoice = (action: "save" | "generate") => Boolean(selected &&
    requiresDfdChangeChoice(savedDfd, dfdRecord?.dfd || null, threatSets, action));

  const generateDfd = async (strategy?: DfdChangeStrategy) => {
    if (!selected) return;
    if (!strategy && requiresChangeChoice("generate")) { setChangeDialog("generate"); return; }
    setBusy(true);
    setMessage(null);
    try {
      const generated = await api<DFDRecord>(`/api/projects/${selected.id}/dfd/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ change_strategy: strategy || null }),
      }, DFD_GENERATION_TIMEOUT_MS);
      const layout = await layoutDfd(generated.dfd);
      const saved = await api<DFDRecord>(`/api/projects/${selected.id}/dfd`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dfd: generated.dfd, layout }),
      });
      const record = { ...saved, provider: generated.provider, model: generated.model };
      setDfdRecord(record);
      setSavedDfd(structuredClone(record.dfd));
      setDfdChange(await api<DfdChange | null>(`/api/projects/${selected.id}/dfd/change`));
      setDirty(false);
      await loadThreats(selected.id);
      setMessage(`Draft DFD generated with ${record.model || "the configured model"}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "DFD generation failed");
    } finally {
      setBusy(false);
    }
  };

  const saveDfd = async (strategy?: DfdChangeStrategy) => {
    if (!selected || !dfdRecord) return;
    if (!strategy && requiresChangeChoice("save")) { setChangeDialog("save"); return; }
    setBusy(true);
    setMessage(null);
    try {
      const record = await api<DFDRecord>(`/api/projects/${selected.id}/dfd`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dfd: dfdRecord.dfd, layout: dfdRecord.layout, change_strategy: strategy || null }),
      });
      setDfdRecord(record);
      setSavedDfd(structuredClone(record.dfd));
      setDfdChange(await api<DfdChange | null>(`/api/projects/${selected.id}/dfd/change`));
      setDirty(false);
      await loadThreats(selected.id);
      setMessage("DFD draft and canvas layout saved.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not save DFD");
    } finally {
      setBusy(false);
    }
  };

  const approveDfd = async () => {
    if (!selected || !dfdRecord || dirty) return;
    if (!window.confirm("Approve this exact DFD for later threat generation?")) return;
    setBusy(true);
    setMessage(null);
    try {
      const record = await api<DFDRecord>(`/api/projects/${selected.id}/dfd/approve`, {
        method: "POST",
      });
      setDfdRecord(record);
      setSavedDfd(structuredClone(record.dfd));
      setDfdChange(await api<DfdChange | null>(`/api/projects/${selected.id}/dfd/change`));
      setMessage("DFD approved and ready for grounded threat generation.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not approve DFD");
    } finally {
      setBusy(false);
    }
  };

  const generateThreats = async () => {
    if (!selected || !dfdRecord || dfdRecord.dfd.status !== "approved") return;
    setBusy(true);
    setMessage(null);
    try {
      const generated = await api<ThreatSet>(
        `/api/projects/${selected.id}/threats/generate`,
        { method: "POST" },
        THREAT_GENERATION_TIMEOUT_MS,
      );
      await loadThreats(selected.id);
      setMessage(`Generated ${generated.threats.length} grounded threat${generated.threats.length === 1 ? "" : "s"} with ${generated.model}. Excluded ${generated.excluded_count ?? 0} incomplete candidate${generated.excluded_count === 1 ? "" : "s"}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Threat generation failed");
    } finally {
      setBusy(false);
    }
  };

  const applyDfdChange = async () => {
    if (!selected || !dfdChange || dfdChange.status !== "pending") return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await api<ThreatSet>(`/api/projects/${selected.id}/threats/apply-dfd-change`, { method: "POST" }, THREAT_GENERATION_TIMEOUT_MS);
      await loadThreats(selected.id);
      setDfdChange(await api<DfdChange | null>(`/api/projects/${selected.id}/dfd/change`));
      setMessage(`Applied ${dfdChange.strategy.replaceAll("_", " ")} for DFD version ${result.dfd_version}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not apply DFD change");
    } finally {
      setBusy(false);
    }
  };

  const reviewThreats = async (threatSetId: string, request: ThreatReviewRequest) => {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const updated = await api<ThreatSet>(
        `/api/projects/${selected.id}/threats/${threatSetId}/review`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request) },
      );
      setThreatSets((current) => current.map((item) => item.threat_set_id === threatSetId ? updated : item));
      setMessage(`Reviewed ${request.threat_ids.length} threat${request.threat_ids.length === 1 ? "" : "s"}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Threat review failed");
      throw error;
    } finally {
      setBusy(false);
    }
  };

  const removeProject = async () => {
    if (!selected || !window.confirm(`Delete “${selected.name}” and its documents?`)) return;
    setBusy(true);
    try {
      await api<void>(`/api/projects/${selected.id}`, { method: "DELETE" });
      setSelected(null);
      setDfdRecord(null);
      setSavedDfd(null);
      setDfdChange(null);
      setThreatSets([]);
      await loadProjects();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not delete project");
    } finally {
      setBusy(false);
    }
  };

  const toggleSystemType = (value: SystemType, checked: boolean) => {
    const next = checked ? [...systemTypes, value] : systemTypes.filter((item) => item !== value);
    setSystemTypes(next);
    if (value === "ai") {
      setFrameworks((current) =>
        checked
          ? Array.from(new Set([...current, "mitre_atlas"]))
          : current,
      );
    }
  };

  const toggleFramework = (value: Framework, checked: boolean) => {
    setFrameworks((current) =>
      checked ? Array.from(new Set([...current, value])) : current.filter((item) => item !== value),
    );
  };

  const settingsDirty =
    [...systemTypes].sort().join(",") !== [...(selected?.system_types || [])].sort().join(",") ||
    [...frameworks].sort().join(",") !== [...(selected?.frameworks || [])].sort().join(",");

  const canGenerate = Boolean(
    selected?.documents.length &&
    selected.openrouter_consent_acknowledged &&
    selected.system_types.length &&
    selected.frameworks.length &&
    !settingsDirty,
  );

  return (
    <main>
      <header>
        <div>
          <p className="eyebrow">Checkpoint E</p>
          <h1>Threat Modeling Workspace</h1>
          <p className="subtitle">Generate, review, and export grounded threats from an approved data-flow diagram.</p>
        </div>
        <div className="status"><span /> Local workspace</div>
      </header>

      {message && <div className="notice" role="alert">{message}</div>}

      <section className="layout">
        <aside className="panel projects">
          <h2>Projects</h2>
          <form onSubmit={createProject}>
            <label htmlFor="project-name">New project name</label>
            <div className="inline-form">
              <input
                id="project-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                maxLength={120}
                placeholder="Payments platform"
              />
              <button disabled={busy || !name.trim()} type="submit">Create project</button>
            </div>
          </form>
          <div className="project-list">
            {projects.length === 0 && <p className="empty">No saved projects yet.</p>}
            {projects.map((project) => (
              <button
                className={selected?.id === project.id ? "project active" : "project"}
                key={project.id}
                onClick={() => void openProject(project.id)}
              >
                <strong>{project.name}</strong>
                <small>{project.document_count} document{project.document_count === 1 ? "" : "s"}</small>
              </button>
            ))}
          </div>
        </aside>

        <section className="panel workspace">
          {!selected ? (
            <div className="welcome">
              <p className="step">01</p>
              <h2>Create or open a project</h2>
              <p>Upload design evidence, configure the system, and generate an editable DFD.</p>
              <p className="formats">Supported: PDF, DOCX, Markdown, text, PNG, and JPEG.</p>
            </div>
          ) : (
            <>
              <div className="workspace-title">
                <div>
                  <p className="eyebrow">Current project</p>
                  <h2>{selected.name}</h2>
                </div>
                <button className="danger" disabled={busy} onClick={() => void removeProject()}>Delete project</button>
              </div>
              <nav className="tabs" aria-label="Project sections">
                <button className={activeTab === "documents" ? "active" : ""} onClick={() => setActiveTab("documents")}>1. Documents</button>
                <button className={activeTab === "dfd" ? "active" : ""} onClick={() => setActiveTab("dfd")}>2. DFD workspace</button>
                <button className={activeTab === "threats" ? "active" : ""} onClick={() => setActiveTab("threats")}>3. Threats</button>
              </nav>

              {activeTab === "documents" ? (
                <DocumentsPanel project={selected} busy={busy} onUpload={upload} />
              ) : activeTab === "dfd" ? (
                <div className="dfd-workspace">
                  <section className="settings-grid">
                    <div className="settings-card">
                      <p className="eyebrow">System profile</p>
                      <h3>System types</h3>
                      <div className="choice-grid">
                        {SYSTEM_TYPES.map((item) => (
                          <label className="check-row" key={item.value}>
                            <input
                              type="checkbox"
                              checked={systemTypes.includes(item.value)}
                              onChange={(event) => toggleSystemType(item.value, event.target.checked)}
                            />
                            {item.label}
                          </label>
                        ))}
                      </div>
                    </div>
                    <div className="settings-card">
                      <p className="eyebrow">Analysis profile</p>
                      <h3>Threat frameworks</h3>
                      <div className="choice-grid">
                        {FRAMEWORKS.map((item) => {
                          const required = item.required || (item.value === "mitre_atlas" && systemTypes.includes("ai"));
                          return (
                            <label className="check-row" key={item.value}>
                              <input
                                type="checkbox"
                                checked={frameworks.includes(item.value)}
                                disabled={required}
                                onChange={(event) => toggleFramework(item.value, event.target.checked)}
                              />
                              {item.label}{required && <small>required</small>}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  </section>
                  <button className="secondary" disabled={busy || !systemTypes.length} onClick={() => void saveSettings()}>
                    Save system profile
                  </button>

                  {!selected.openrouter_consent_acknowledged && (
                    <section className="cloud-disclosure">
                      <div>
                        <p className="eyebrow">Cloud disclosure</p>
                        <h3>OpenRouter will receive the uploaded design content</h3>
                        <p>Docling-structured document content and approved DFD content will be sent through OpenRouter to the configured generation models. Use only synthetic, public, or explicitly approved non-sensitive documents.</p>
                      </div>
                      <button disabled={busy} onClick={() => void acknowledgeOpenRouter()}>I understand and agree</button>
                    </section>
                  )}

                  <div className="generation-row">
                    <div>
                      <p className="eyebrow">Structured extraction</p>
                      <h3>{dfdRecord ? "Regenerate draft from evidence" : "Generate the first DFD draft"}</h3>
                    </div>
                    <button disabled={busy || !canGenerate} onClick={() => void generateDfd()}>
                      {busy ? "Working…" : dfdRecord ? "Regenerate DFD" : "Generate DFD"}
                    </button>
                  </div>

                  {dfdChange && <section className="change-banner">
                    <b>DFD change: {dfdChange.strategy.replaceAll("_", " ")}</b>
                    <span>Source DFD version {dfdChange.source_dfd_version} · {dfdChange.status === "pending" ? "Pending" : "Completed"}</span>
                    {dfdChange.full_reason && <small>Update affected will regenerate all: {dfdChange.full_reason}.</small>}
                    {dfdChange.status === "pending" && dfdRecord?.dfd.status === "approved" && <button disabled={busy} onClick={() => void applyDfdChange()}>Apply DFD change</button>}
                    {dfdChange.status === "pending" && dfdRecord?.dfd.status === "draft" && <small>Approve the changed DFD before applying this choice.</small>}
                  </section>}

                  {dfdRecord && (
                    <section className="dfd-card">
                      <div className="dfd-heading">
                        <div>
                          <p className="eyebrow">DFD version {dfdRecord.dfd.dfd_version}</p>
                          <input
                            className="title-input"
                            value={dfdRecord.dfd.title}
                            onChange={(event) => {
                              setDfdRecord({ ...dfdRecord, dfd: { ...dfdRecord.dfd, title: event.target.value, status: "draft", approved_at: undefined } });
                              setDirty(true);
                            }}
                          />
                        </div>
                        <span className={`dfd-status ${dfdRecord.dfd.status}`}>{dfdRecord.dfd.status}</span>
                      </div>
                      <DFDCanvas
                        dfd={dfdRecord.dfd}
                        layout={dfdRecord.layout}
                        onChange={(dfd: DFD, layout: CanvasLayout) => {
                          setDfdRecord({ ...dfdRecord, dfd, layout });
                          setDirty(true);
                        }}
                      />
                      <label className="assumptions-field">
                        Assumptions (one per line)
                        <textarea
                          value={dfdRecord.dfd.assumptions.join("\n")}
                          onChange={(event) => {
                            setDfdRecord({
                              ...dfdRecord,
                              dfd: {
                                ...dfdRecord.dfd,
                                assumptions: event.target.value.split("\n").filter(Boolean),
                                status: "draft",
                                approved_at: undefined,
                              },
                            });
                            setDirty(true);
                          }}
                        />
                      </label>
                      <div className="dfd-actions">
                        <span>{dirty ? "Unsaved canvas changes" : "Saved"}</span>
                        <button className="secondary" disabled={busy || !dirty} onClick={() => void saveDfd()}>Save DFD</button>
                        <button
                          disabled={busy || dirty || dfdRecord.dfd.status === "approved"}
                          onClick={() => void approveDfd()}
                        >Approve exact DFD</button>
                      </div>
                    </section>
                  )}
                </div>
              ) : (
                <ThreatSetPanel
                  key={selected.id}
                  threatSets={threatSets}
                  dfd={dfdRecord?.dfd || null}
                  busy={busy}
                  canGenerate={dfdRecord?.dfd.status === "approved" && !dirty && !settingsDirty && dfdChange?.status !== "pending"}
                  onGenerate={generateThreats}
                  dfdChange={dfdChange}
                  onApplyDfdChange={applyDfdChange}
                  onReview={reviewThreats}
                  projectId={selected.id}
                />
              )}
            </>
          )}
        </section>
      </section>
      {changeDialog && <div className="modal-backdrop" role="presentation">
        <section className="change-dialog" role="dialog" aria-modal="true" aria-label="Handle existing threats">
          <h2>How should existing threats be handled?</h2>
          <p>This DFD has a threat set. Your choice will be saved with the new draft. Threat generation waits until you approve the changed DFD.</p>
          <div className="change-options">
            <button onClick={() => { const action = changeDialog; setChangeDialog(null); void (action === "save" ? saveDfd("regenerate_all") : generateDfd("regenerate_all")); }}>Regenerate all <small>Create a complete new threat set after reapproval.</small></button>
            <button onClick={() => { const action = changeDialog; setChangeDialog(null); void (action === "save" ? saveDfd("update_affected") : generateDfd("update_affected")); }}>Update affected <small>Regenerate changed elements and retain unchanged threats.</small></button>
            <button onClick={() => { const action = changeDialog; setChangeDialog(null); void (action === "save" ? saveDfd("keep_existing") : generateDfd("keep_existing")); }}>Keep existing <small>Make no threat model call; keep the old set marked stale.</small></button>
          </div>
          <button className="secondary" onClick={() => setChangeDialog(null)}>Cancel</button>
        </section>
      </div>}
    </main>
  );
}

export function ThreatSetPanel({
  threatSets,
  dfd,
  busy,
  canGenerate,
  onGenerate,
  dfdChange,
  onApplyDfdChange,
  onReview,
  projectId,
}: {
  threatSets: ThreatSet[];
  dfd: DFD | null;
  busy: boolean;
  canGenerate: boolean;
  onGenerate: () => void;
  dfdChange?: DfdChange | null;
  onApplyDfdChange?: () => Promise<void>;
  onReview?: (threatSetId: string, request: ThreatReviewRequest) => Promise<void>;
  projectId?: string;
}) {
  const [selectedSetId, setSelectedSetId] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [strideFilter, setStrideFilter] = useState("");
  const [targetFilter, setTargetFilter] = useState("");
  const [minRisk, setMinRisk] = useState(0);
  const [maxRisk, setMaxRisk] = useState(25);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [editDraft, setEditDraft] = useState<Threat | null>(null);
  const latest = threatSets.find((item) => item.threat_set_id === selectedSetId) || threatSets[0];
  const visible = latest ? filterThreats(latest.threats, { status: statusFilter, stride: strideFilter, target: targetFilter, minRisk, maxRisk }) : [];
  const counts = latest ? reviewCounts(latest.threats) : null;
  const exportBase = projectId && latest ? `/api/projects/${projectId}/threats/${latest.threat_set_id}` : "";
  const targetNames = new Map<string, string>();
  if (latest && !latest.stale) {
    dfd?.nodes.forEach((item) => targetNames.set(item.id, item.name));
    dfd?.data_flows.forEach((item) => targetNames.set(item.id, item.name));
    dfd?.trust_boundaries.forEach((item) => targetNames.set(item.id, item.name));
  }
  const review = (ids: string[], decision: "accepted" | "rejected") => {
    if (!latest || !onReview || !ids.length) return;
    void onReview(latest.threat_set_id, { threat_ids: ids, decision }).then(() => setSelectedIds([])).catch(() => {});
  };
  const toggleSelected = (id: string) => setSelectedIds((current) => current.includes(id) ? current.filter((item) => item !== id) : [...current, id]);
  const saveEdit = () => {
    if (!latest || !editDraft || !onReview) return;
    const { threat_id, title, scenario, impact, rationale, mitigations, risk, mapping_decisions, extensions, review_notes } = editDraft;
    void onReview(latest.threat_set_id, {
      threat_ids: [threat_id], decision: "edited", notes: review_notes || "",
      edited_threat: { title, scenario, impact, rationale, mitigations, risk, mapping_decisions, extensions: { risk_assessment: extensions?.risk_assessment || null } },
    }).then(() => setEditDraft(null)).catch(() => {});
  };
  return (
    <div className="threat-workspace">
      <div className="generation-row">
        <div>
          <p className="eyebrow">Grounded generation</p>
          <h3>Enumerate, map, mitigate, and self-review threats</h3>
          <p>Generation requires the exact approved DFD and an available Neo4j knowledge snapshot.</p>
        </div>
        <button disabled={busy || !canGenerate} onClick={onGenerate}>
          {busy ? "Generating…" : latest ? "Generate new threat set" : "Generate threats"}
        </button>
      </div>
      {dfdChange?.status === "pending" && <section className="change-banner">
        <b>DFD change: {dfdChange.strategy.replaceAll("_", " ")}</b>
        <span>Source DFD version {dfdChange.source_dfd_version}</span>
        {dfdChange.full_reason && <small>Update affected will regenerate all: {dfdChange.full_reason}.</small>}
        {dfd?.status === "approved" && onApplyDfdChange ? <button disabled={busy} onClick={() => void onApplyDfdChange()}>Apply DFD change</button> : <small>Approve the changed DFD before applying this choice.</small>}
      </section>}
      {!canGenerate && dfdChange?.status !== "pending" && <p className="empty">Approve and save the DFD before generating threats.</p>}
      {!latest ? (
        <p className="empty">No threat sets have been generated for this project.</p>
      ) : (
        <section className="threat-set">
          <div className="review-toolbar">
            <label>Threat set
              <select value={latest.threat_set_id} onChange={(event) => { setSelectedSetId(event.target.value); setSelectedIds([]); setEditDraft(null); }}>
                {threatSets.map((item) => <option key={item.threat_set_id} value={item.threat_set_id}>{new Date(item.created_at).toLocaleString()} · {item.model} · DFD v{item.dfd_version}</option>)}
              </select>
            </label>
            <label>Status <select value={statusFilter} onChange={(event) => { setStatusFilter(event.target.value); setSelectedIds([]); }}><option value="">All</option>{["unreviewed", "accepted", "rejected", "edited"].map((item) => <option key={item} value={item}>{item}</option>)}</select></label>
            <label>STRIDE <select value={strideFilter} onChange={(event) => { setStrideFilter(event.target.value); setSelectedIds([]); }}><option value="">All</option>{Array.from(new Set(latest.threats.map((item) => item.stride_category))).map((item) => <option key={item} value={item}>{item.replaceAll("_", " ")}</option>)}</select></label>
            <label>Target <select value={targetFilter} onChange={(event) => { setTargetFilter(event.target.value); setSelectedIds([]); }}><option value="">All</option>{Array.from(new Set(latest.threats.map((item) => item.target_id))).map((item) => <option key={item} value={item}>{targetNames.get(item) || item}</option>)}</select></label>
            <label>Minimum risk <input type="number" min="0" max="25" value={minRisk} onChange={(event) => { setMinRisk(Number(event.target.value)); setSelectedIds([]); }} /></label>
            <label>Maximum risk <input type="number" min="0" max="25" value={maxRisk} onChange={(event) => { setMaxRisk(Number(event.target.value)); setSelectedIds([]); }} /></label>
          </div>
          <div className="threat-set-heading">
            <div>
              <p className="eyebrow">DFD version {latest.dfd_version}</p>
              <h3>{latest.threats.length} generated threat{latest.threats.length === 1 ? "" : "s"}</h3>
              <small>Excluded incomplete candidates: {latest.excluded_count ?? 0}</small>
              <small>Enumeration excluded: {((latest.enumeration_exclusion_rate ?? 0) * 100).toFixed(1)}% · Mapping excluded: {((latest.mapping_exclusion_rate ?? 0) * 100).toFixed(1)}%</small>
              <small>Empty model responses: {latest.empty_response_rate == null ? "N/A" : `${(latest.empty_response_rate * 100).toFixed(1)}%`}</small>
              <small>Model cost: {latest.run_cost_estimated ? "about " : ""}${(latest.run_cost_usd ?? 0).toFixed(4)}</small>
              <small>{latest.model} through {latest.provider}</small>
            </div>
            {latest.stale && <span className="stale-warning">Stale — DFD changed</span>}
          </div>
          {counts && <p className="review-counts">Accepted: {counts.accepted} · Edited: {counts.edited} · Rejected: {counts.rejected} · Unreviewed: {counts.unreviewed}</p>}
          <div className="review-toolbar">
            <button className="secondary" disabled={busy || !visible.length} onClick={() => setSelectedIds(visible.map((item) => item.threat_id))}>Select visible</button>
            <button className="secondary" disabled={busy || !selectedIds.length} onClick={() => setSelectedIds([])}>Clear selection</button>
            <button disabled={busy || !selectedIds.length} onClick={() => review(selectedIds, "accepted")}>Accept selected ({selectedIds.length})</button>
            <button className="secondary" disabled={busy || !selectedIds.length} onClick={() => review(selectedIds, "rejected")}>Reject selected</button>
          </div>
          {exportBase && <div className="export-row">
            <span>PDF and DOCX include accepted and edited threats ({counts!.accepted + counts!.edited}); rejected and unreviewed threats are excluded.</span>
            <a href={`${exportBase}/export.pdf`} download>Download PDF</a>
            <a href={`${exportBase}/export.docx`} download>Download DOCX</a>
            <a href={`${exportBase}/export.json`} download>Threat JSON</a>
            <a href={`/api/projects/${projectId}/dfd/export.json`} download>DFD JSON</a>
          </div>}
          {exportBase && <div className="export-row">
            <span>Draft for expert review: every threat with its review status, a summary table, and named technique mappings.</span>
            <a href={`${exportBase}/export.docx?scope=draft`} download>Draft DOCX</a>
            <a href={`${exportBase}/export.pdf?scope=draft`} download>Draft PDF</a>
          </div>}
          <div className="threat-list">
            {visible.map((threat) => (
              <article className="threat-card" key={threat.threat_id}>
                <div className="threat-title">
                  <div>
                    {onReview && <label className="threat-select"><input type="checkbox" checked={selectedIds.includes(threat.threat_id)} onChange={() => toggleSelected(threat.threat_id)} /> Select</label>}
                    <span>{threat.stride_category.replaceAll("_", " ")}</span>
                    <h4>{threat.title}</h4>
                    <small>{targetNames.get(threat.target_id) || threat.target_id} · {threat.target_type.replaceAll("_", " ")}</small>
                  </div>
                  <strong>Risk {threat.risk.score}/25</strong>
                </div>
                <p><b>Review:</b> {threat.review_status}{threat.review_notes ? ` · ${threat.review_notes}` : ""}</p>
                <p>{threat.scenario}</p>
                <dl>
                  <div><dt>Impact</dt><dd>{threat.impact}</dd></div>
                  <div><dt>Rationale</dt><dd>{threat.rationale}</dd></div>
                  <div><dt>Risk basis</dt><dd>L{threat.risk.likelihood} × I{threat.risk.impact}: {threat.risk.rationale}</dd></div>
                </dl>
                {threat.extensions?.risk_assessment && <p>Supplementary risk: {threat.extensions.risk_assessment.method === "cvss" ? `Reviewer supplied CVSS ${threat.extensions.risk_assessment.score}/10` : threat.extensions.risk_assessment.method === "dread" ? `DREAD mean ${threat.extensions.risk_assessment.mean}/10` : `${threat.extensions.risk_assessment.label}: ${threat.extensions.risk_assessment.value}/10`}</p>}
                <div className="threat-columns">
                  <div>
                    <h5>Mitigations</h5>
                    <ul>{threat.mitigations.map((item) => <li key={item}>{item}</li>)}</ul>
                  </div>
                  <div>
                    <h5>Knowledge evidence</h5>
                    <ul>{threat.knowledge_evidence.map((item) => <li key={`${item.dataset}:${item.external_id}`}><b>{item.external_id}</b> — {item.name}</li>)}</ul>
                  </div>
                </div>
                <div className="mapping-list">
                  {threat.mapping_decisions.map((decision) => (
                    <div key={decision.framework}>
                      <b>{decision.framework === "mitre_attack" ? "MITRE ATT&CK" : "MITRE ATLAS"}</b>
                      <span>{decision.status === "mapped" ? decision.technique_ids.join(", ") : "No defensible mapping"}</span>
                      <small>{decision.reason}</small>
                    </div>
                  ))}
                </div>
                {onReview && <div className="review-actions">
                  <button disabled={busy} onClick={() => review([threat.threat_id], "accepted")}>Accept</button>
                  <button className="secondary" disabled={busy} onClick={() => review([threat.threat_id], "rejected")}>Reject</button>
                  <button className="secondary" disabled={busy} onClick={() => setEditDraft(structuredClone(threat))}>Edit</button>
                </div>}
                {editDraft?.threat_id === threat.threat_id && <ThreatEditor original={threat} draft={editDraft} onChange={setEditDraft} onSave={saveEdit} onCancel={() => setEditDraft(null)} busy={busy} />}
              </article>
            ))}
            {!visible.length && <p className="empty">No threats match these filters.</p>}
          </div>
        </section>
      )}
    </div>
  );
}

function ThreatEditor({ original, draft, onChange, onSave, onCancel, busy }: {
  original: Threat;
  draft: Threat;
  onChange: (draft: Threat) => void;
  onSave: () => void;
  onCancel: () => void;
  busy: boolean;
}) {
  const textField = (key: "title" | "scenario" | "impact" | "rationale" | "review_notes", label: string) => (
    <label>{label}<textarea value={draft[key] || ""} onChange={(event) => onChange({ ...draft, [key]: event.target.value })} /></label>
  );
  const updateRisk = (key: "likelihood" | "impact", value: number) => {
    const risk = { ...draft.risk, [key]: value };
    onChange({ ...draft, risk: { ...risk, score: risk.likelihood * risk.impact } });
  };
  const updateSupplement = (value: RiskAssessment | undefined) => onChange({
    ...draft, extensions: { ...draft.extensions, ...(value ? { risk_assessment: value } : { risk_assessment: undefined }) },
  });
  const supplement = draft.extensions?.risk_assessment;
  return <div className="threat-editor">
    <h5>Edit threat</h5>
    <div className="editor-grid">
      {textField("title", "Title")}
      {textField("scenario", "Scenario")}
      {textField("impact", "Impact")}
      {textField("rationale", "Rationale")}
      <label>Mitigations, one per line<textarea value={draft.mitigations.join("\n")} onChange={(event) => onChange({ ...draft, mitigations: event.target.value.split("\n").map((item) => item.trim()).filter(Boolean) })} /></label>
      <label>Risk rationale<textarea value={draft.risk.rationale} onChange={(event) => onChange({ ...draft, risk: { ...draft.risk, rationale: event.target.value } })} /></label>
      <label>Likelihood (1–5)<input type="number" min="1" max="5" value={draft.risk.likelihood} onChange={(event) => updateRisk("likelihood", Number(event.target.value))} /></label>
      <label>Impact rating (1–5)<input type="number" min="1" max="5" value={draft.risk.impact} onChange={(event) => updateRisk("impact", Number(event.target.value))} /></label>
      {textField("review_notes", "Reviewer notes")}
    </div>
    <h5>Technique mappings</h5>
    {draft.mapping_decisions.map((decision, index) => {
      const eligible = eligibleMappingIds(original, decision.framework);
      const update = (value: typeof decision) => onChange({ ...draft, mapping_decisions: draft.mapping_decisions.map((item, itemIndex) => itemIndex === index ? value : item) });
      return <div className="mapping-editor" key={decision.framework}>
        <b>{decision.framework === "mitre_attack" ? "MITRE ATT&CK" : "MITRE ATLAS"}</b>
        <label>Decision <select value={decision.status} onChange={(event) => update({ ...decision, status: event.target.value as typeof decision.status, technique_ids: event.target.value === "no_defensible_mapping" ? [] : decision.technique_ids })}>
          <option value="no_defensible_mapping">No defensible mapping</option>
          <option value="mapped">Mapped</option>
        </select></label>
        {decision.status === "mapped" && <div className="mapping-options">{eligible.map((id) => <label key={id}><input type="checkbox" checked={decision.technique_ids.includes(id)} onChange={(event) => update({ ...decision, technique_ids: event.target.checked ? [...decision.technique_ids, id] : decision.technique_ids.filter((item) => item !== id) })} /> {id}</label>)}{!eligible.length && <small>No stored evidence IDs available for this framework.</small>}</div>}
        <label>Reason <textarea value={decision.reason} onChange={(event) => update({ ...decision, reason: event.target.value })} /></label>
      </div>;
    })}
    <h5>Supplementary risk (optional)</h5>
    <label>Method <select value={supplement?.method || ""} onChange={(event) => {
      const method = event.target.value;
      updateSupplement(method === "cvss" ? { method: "cvss", score: 0 } : method === "dread" ? { method: "dread", factors: { damage: 0, reproducibility: 0, exploitability: 0, affected_users: 0, discoverability: 0 } } : method === "custom" ? { method: "custom", label: "", value: 0 } : undefined);
    }}><option value="">None</option><option value="cvss">CVSS (manual score)</option><option value="dread">DREAD</option><option value="custom">Custom</option></select></label>
    {supplement?.method === "cvss" && <label>Reviewer supplied CVSS score (0–10)<input type="number" min="0" max="10" step="0.1" value={supplement.score} onChange={(event) => updateSupplement({ ...supplement, score: Number(event.target.value) })} /></label>}
    {supplement?.method === "dread" && <div className="editor-grid">{(Object.keys(supplement.factors) as Array<keyof typeof supplement.factors>).map((key) => <label key={key}>{key.replaceAll("_", " ")} (0–10)<input type="number" min="0" max="10" value={supplement.factors[key]} onChange={(event) => updateSupplement({ ...supplement, factors: { ...supplement.factors, [key]: Number(event.target.value) } })} /></label>)}</div>}
    {supplement?.method === "custom" && <div className="editor-grid"><label>Scale name<input value={supplement.label} onChange={(event) => updateSupplement({ ...supplement, label: event.target.value })} /></label><label>Value (0–10)<input type="number" min="0" max="10" value={supplement.value} onChange={(event) => updateSupplement({ ...supplement, value: Number(event.target.value) })} /></label></div>}
    <div className="review-actions"><button disabled={busy} onClick={onSave}>Save edited threat</button><button className="secondary" disabled={busy} onClick={onCancel}>Cancel</button></div>
  </div>;
}

function DocumentsPanel({
  project,
  busy,
  onUpload,
}: {
  project: Project;
  busy: boolean;
  onUpload: (file: File) => Promise<void>;
}) {
  return (
    <>
      <label className={busy ? "dropzone disabled" : "dropzone"}>
        <input
          type="file"
          accept=".pdf,.docx,.md,.markdown,.txt,.png,.jpg,.jpeg"
          disabled={busy}
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void onUpload(file);
            event.target.value = "";
          }}
        />
        <span className="upload-icon">+</span>
        <strong>{busy ? "Working…" : "Add a design document"}</strong>
        <small>PDF, DOCX, Markdown, text, PNG, or JPEG · maximum 10 MiB</small>
      </label>
      <div className="documents">
        {project.documents.length === 0 && <p className="empty">This project has no documents.</p>}
        {project.documents.map((document) => (
          <article className="document" key={document.id}>
            <div className="document-heading">
              <div>
                <strong>{document.original_filename}</strong>
                <small>{document.document_type.toUpperCase()} · {formatBytes(document.size_bytes)}</small>
              </div>
              <span className={document.extraction_status === "extracted" ? "badge ready" : "badge pending"}>
                {document.extraction_status === "extracted"
                  ? document.extracted_assets.length
                    ? `Structured + ${document.extracted_assets.length} visual${document.extracted_assets.length === 1 ? "" : "s"}`
                    : "Structured text extracted"
                  : "Ready for vision"}
              </span>
            </div>
            {document.preview_available ? (
              <img
                src={`/api/projects/${project.id}/documents/${document.id}/file`}
                alt={`Preview of ${document.original_filename}`}
              />
            ) : (
              <pre>{document.text_excerpt || "No extractable text found."}</pre>
            )}
            {document.extracted_assets.length > 0 && (
              <div className="extracted-assets">
                {document.extracted_assets.map((asset) => (
                  <figure key={asset.asset_index}>
                    <img
                      src={`/api/projects/${project.id}/documents/${document.id}/assets/${asset.asset_index}`}
                      alt={`${asset.kind} extracted from ${document.original_filename}${asset.page_number ? ` page ${asset.page_number}` : ""}`}
                    />
                    <figcaption>
                      {asset.kind}{asset.page_number ? ` · page ${asset.page_number}` : ""}
                      {asset.include_in_model ? " · sent to model" : " · stored only"}
                    </figcaption>
                  </figure>
                ))}
              </div>
            )}
          </article>
        ))}
      </div>
    </>
  );
}
