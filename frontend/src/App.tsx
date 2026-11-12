import { FormEvent, useEffect, useState } from "react";

type DocumentRecord = {
  id: string;
  original_filename: string;
  media_type: string;
  document_type: string;
  size_bytes: number;
  extraction_status: "extracted" | "pending_vision";
  text_excerpt: string;
  preview_available: boolean;
};

type ProjectSummary = {
  id: string;
  name: string;
  document_count: number;
  updated_at: string;
};

type Project = ProjectSummary & { documents: DocumentRecord[] };

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, options);
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(payload.detail || `Request failed (${response.status})`);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

export default function App() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [selected, setSelected] = useState<Project | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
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

  const openProject = async (id: string) => {
    setMessage(null);
    try {
      setSelected(await api<Project>(`/api/projects/${id}`));
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not open project");
    }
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
      setSelected(project);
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
      await api<DocumentRecord>(`/api/projects/${selected.id}/documents`, {
        method: "POST",
        body: data,
      });
      await openProject(selected.id);
      await loadProjects();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Upload failed");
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
      await loadProjects();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not delete project");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main>
      <header>
        <div>
          <p className="eyebrow">Checkpoint A</p>
          <h1>Threat Modeling Workspace</h1>
          <p className="subtitle">Start with the evidence. Models and diagrams come later.</p>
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
              <p>Each project keeps its source documents together and can be reopened after restarting the application.</p>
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

              <label className={busy ? "dropzone disabled" : "dropzone"}>
                <input
                  type="file"
                  accept=".pdf,.docx,.md,.markdown,.txt,.png,.jpg,.jpeg"
                  disabled={busy}
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (file) void upload(file);
                    event.target.value = "";
                  }}
                />
                <span className="upload-icon">+</span>
                <strong>{busy ? "Working…" : "Add a design document"}</strong>
                <small>PDF, DOCX, Markdown, text, PNG, or JPEG · maximum 10 MiB</small>
              </label>

              <div className="documents">
                {selected.documents.length === 0 && <p className="empty">This project has no documents.</p>}
                {selected.documents.map((document) => (
                  <article className="document" key={document.id}>
                    <div className="document-heading">
                      <div>
                        <strong>{document.original_filename}</strong>
                        <small>{document.document_type.toUpperCase()} · {formatBytes(document.size_bytes)}</small>
                      </div>
                      <span className={document.extraction_status === "extracted" ? "badge ready" : "badge pending"}>
                        {document.extraction_status === "extracted" ? "Text extracted" : "Ready for vision"}
                      </span>
                    </div>
                    {document.preview_available ? (
                      <img
                        src={`/api/projects/${selected.id}/documents/${document.id}/file`}
                        alt={`Preview of ${document.original_filename}`}
                      />
                    ) : (
                      <pre>{document.text_excerpt || "No extractable text found."}</pre>
                    )}
                  </article>
                ))}
              </div>
            </>
          )}
        </section>
      </section>
    </main>
  );
}
