import { FormEvent, useEffect, useState } from "react";

import DFDCanvas from "./DFDCanvas";
import { layoutDfd } from "./dfd-layout";
import {
  CanvasLayout,
  DFD,
  DFDRecord,
  DocumentRecord,
  Framework,
  Project,
  ProjectSummary,
  SystemType,
  ThreatSet,
} from "./types";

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
      return;
    }
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.detail || "Could not load DFD");
    }
    setDfdRecord(await response.json());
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

  const generateDfd = async () => {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const generated = await api<DFDRecord>(`/api/projects/${selected.id}/dfd/generate`, {
        method: "POST",
      }, DFD_GENERATION_TIMEOUT_MS);
      const layout = await layoutDfd(generated.dfd);
      const saved = await api<DFDRecord>(`/api/projects/${selected.id}/dfd`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dfd: generated.dfd, layout }),
      });
      const record = { ...saved, provider: generated.provider, model: generated.model };
      setDfdRecord(record);
      setDirty(false);
      await loadThreats(selected.id);
      setMessage(`Draft DFD generated with ${record.model || "the configured model"}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "DFD generation failed");
    } finally {
      setBusy(false);
    }
  };

  const saveDfd = async () => {
    if (!selected || !dfdRecord) return;
    setBusy(true);
    setMessage(null);
    try {
      const record = await api<DFDRecord>(`/api/projects/${selected.id}/dfd`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dfd: dfdRecord.dfd, layout: dfdRecord.layout }),
      });
      setDfdRecord(record);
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
      setMessage(`Generated ${generated.threats.length} grounded threat${generated.threats.length === 1 ? "" : "s"} with ${generated.model}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Threat generation failed");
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
          <p className="eyebrow">Checkpoint D</p>
          <h1>Threat Modeling Workspace</h1>
          <p className="subtitle">Turn an approved data-flow diagram into a grounded threat set.</p>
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
                  threatSets={threatSets}
                  dfd={dfdRecord?.dfd || null}
                  busy={busy}
                  canGenerate={dfdRecord?.dfd.status === "approved" && !dirty && !settingsDirty}
                  onGenerate={generateThreats}
                />
              )}
            </>
          )}
        </section>
      </section>
    </main>
  );
}

export function ThreatSetPanel({
  threatSets,
  dfd,
  busy,
  canGenerate,
  onGenerate,
}: {
  threatSets: ThreatSet[];
  dfd: DFD | null;
  busy: boolean;
  canGenerate: boolean;
  onGenerate: () => void;
}) {
  const latest = threatSets[0];
  const targetNames = new Map<string, string>();
  dfd?.nodes.forEach((item) => targetNames.set(item.id, item.name));
  dfd?.data_flows.forEach((item) => targetNames.set(item.id, item.name));
  dfd?.trust_boundaries.forEach((item) => targetNames.set(item.id, item.name));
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
      {!canGenerate && <p className="empty">Approve and save the DFD before generating threats.</p>}
      {!latest ? (
        <p className="empty">No threat sets have been generated for this project.</p>
      ) : (
        <section className="threat-set">
          <div className="threat-set-heading">
            <div>
              <p className="eyebrow">DFD version {latest.dfd_version}</p>
              <h3>{latest.threats.length} generated threat{latest.threats.length === 1 ? "" : "s"}</h3>
              <small>{latest.model} through {latest.provider}</small>
            </div>
            {latest.stale && <span className="stale-warning">Stale — DFD changed</span>}
          </div>
          <div className="threat-list">
            {latest.threats.map((threat) => (
              <article className="threat-card" key={threat.threat_id}>
                <div className="threat-title">
                  <div>
                    <span>{threat.stride_category.replaceAll("_", " ")}</span>
                    <h4>{threat.title}</h4>
                    <small>{targetNames.get(threat.target_id) || threat.target_id} · {threat.target_type.replaceAll("_", " ")}</small>
                  </div>
                  <strong>Risk {threat.risk.score}/25</strong>
                </div>
                <p>{threat.scenario}</p>
                <dl>
                  <div><dt>Impact</dt><dd>{threat.impact}</dd></div>
                  <div><dt>Rationale</dt><dd>{threat.rationale}</dd></div>
                  <div><dt>Risk basis</dt><dd>L{threat.risk.likelihood} × I{threat.risk.impact}: {threat.risk.rationale}</dd></div>
                </dl>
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
              </article>
            ))}
          </div>
        </section>
      )}
    </div>
  );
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
