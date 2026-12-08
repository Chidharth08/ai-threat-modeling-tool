"""Point-in-time threat reports: the human-reviewed report and the draft for expert review."""

from html import escape
from io import BytesIO

from docx import Document
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def safe_text(value: str) -> str:
    """Keep untrusted text printable in both XML-based report formats."""
    return "".join(
        char if char in "\t\n\r" or 0x20 <= ord(char) <= 0xD7FF
        or 0xE000 <= ord(char) <= 0xFFFD or 0x10000 <= ord(char) <= 0x10FFFF
        else " "
        for char in value
    )


FRAMEWORK_LABELS = {"mitre_attack": "MITRE ATT&CK", "mitre_atlas": "MITRE ATLAS"}
REPORT_SCOPES = ("reviewed", "draft")


def _technique_label(technique_id: str, evidence_names: dict[str, str]) -> str:
    name = evidence_names.get(technique_id)
    return f"{technique_id} {name}" if name else technique_id


def _evidence_names(threat: dict) -> dict[str, str]:
    """Names of a threat's stored evidence records. Mapped IDs must be grounded in this evidence,
    so it names them without a graph request (plan E: export reads persisted data only)."""
    return {item["external_id"]: item["name"] for item in threat["knowledge_evidence"]}


def report_sections(project: dict, threat_set: dict, current_dfd: dict | None, *,
                    scope: str = "reviewed") -> list[tuple]:
    """Build report sections. "reviewed" holds accepted and edited threats only; "draft" (ADR 0024)
    lists every threat with its review status, for an expert who has not reviewed them yet."""
    if scope not in REPORT_SCOPES:
        raise ValueError(f"Unknown report scope: {scope}")
    threats = threat_set["threats"]
    counts = {status: sum(t["review_status"] == status for t in threats) for status in ("accepted", "edited", "rejected", "unreviewed")}
    matching_dfd = current_dfd and current_dfd["dfd_id"] == threat_set["dfd_id"] and current_dfd["dfd_version"] == threat_set["dfd_version"]
    names = {}
    if matching_dfd:
        for collection in ("nodes", "data_flows", "trust_boundaries"):
            names.update((item["id"], item["name"]) for item in current_dfd[collection])
    draft = scope == "draft"
    sections = [
        ("title", "Threat model draft for expert review" if draft else "Threat model report"),
        ("body", f"Project: {project['name']}"),
        ("body", f"DFD ID: {threat_set['dfd_id']} | DFD version {threat_set['dfd_version']}"),
        ("body", f"Generated: {threat_set['created_at']} | Model: {threat_set['model']} via {threat_set['provider']}"),
        ("body", "Stale threat set: Yes" if threat_set.get("stale") else "Stale threat set: No"),
        ("body", f"Accepted: {counts['accepted']} | Edited: {counts['edited']} | Rejected: {counts['rejected']} | Unreviewed: {counts['unreviewed']}"),
        ("body", "AI-generated threats that have not been reviewed by a security expert. Every threat is "
                 "listed with its review status. Technique mappings were chosen from MITRE knowledge-base "
                 "records retrieved for each threat and should be checked." if draft else
                 "This report includes accepted and edited threats only."),
    ]
    included = threats if draft else [t for t in threats if t["review_status"] in ("accepted", "edited")]
    if not included:
        sections.append(("body", "No threats to report." if draft else "No accepted or edited threats to report."))
        return sections

    def target_name(threat):
        return names.get(threat["target_id"], threat["target_id"])

    def mapping_cell(threat):
        parts = []
        for decision in threat["mapping_decisions"]:
            if decision["status"] == "mapped":
                parts.extend(_technique_label(tid, _evidence_names(threat)) for tid in decision["technique_ids"])
        return "; ".join(parts) or "No defensible mapping"

    sections.append(("heading", "Summary"))
    rows = [["#", "Threat", "Target", "STRIDE", "Risk (L×I)", "ATT&CK / ATLAS mapping", "Status"]]
    for index, threat in enumerate(included, 1):
        risk = threat["risk"]
        rows.append([str(index), threat["title"], target_name(threat),
                     threat["stride_category"].replace("_", " "),
                     f"{risk['likelihood']}×{risk['impact']} = {risk['score']}",
                     mapping_cell(threat), threat["review_status"]])
    sections.append(("table", rows))

    sections.append(("heading", "Threat details"))
    for index, threat in enumerate(included, 1):
        target = f"{target_name(threat)} ({threat['target_type']}; ID {threat['target_id']})"
        sections.extend([
            ("heading", f"{index}. {threat['title']}"),
            ("body", f"Target: {target}"),
            ("body", f"STRIDE: {threat['stride_category'].replace('_', ' ')} | Review: {threat['review_status']}"),
            ("body", f"Scenario: {threat['scenario']}"),
            ("body", f"Impact: {threat['impact']}"),
            ("body", f"Rationale: {threat['rationale']}"),
            ("body", f"Risk: likelihood {threat['risk']['likelihood']} × impact {threat['risk']['impact']} = {threat['risk']['score']}/25. {threat['risk']['rationale']}"),
        ])
        supplement = threat.get("extensions", {}).get("risk_assessment")
        if supplement:
            if supplement["method"] == "cvss":
                label = f"Reviewer supplied CVSS score: {supplement['score']}/10"
            elif supplement["method"] == "dread":
                label = f"DREAD mean: {supplement['mean']}/10; " + ", ".join(f"{key}: {value}" for key, value in supplement["factors"].items())
            else:
                label = f"Custom risk ({supplement['label']}): {supplement['value']}/10"
            sections.append(("body", label))
        for mitigation in threat["mitigations"]:
            sections.append(("body", f"Mitigation: {mitigation}"))
        for decision in threat["mapping_decisions"]:
            framework = FRAMEWORK_LABELS.get(decision["framework"], decision["framework"])
            if decision["status"] == "mapped":
                sections.append(("body", f"{framework} mapping:"))
                sections.extend(("bullet", _technique_label(tid, _evidence_names(threat))) for tid in decision["technique_ids"])
                sections.append(("body", f"Mapping reason: {decision['reason']}"))
            else:
                sections.append(("body", f"{framework} mapping: no defensible mapping. {decision['reason']}"))
        if threat["knowledge_evidence"]:
            sections.append(("body", "Supporting knowledge-base entries:"))
            sections.extend(("bullet", f"{evidence['external_id']} {evidence['name']}")
                            for evidence in threat["knowledge_evidence"])
        if threat.get("review_notes"):
            sections.append(("body", f"Reviewer notes: {threat['review_notes']}"))
    return sections


def render_docx(sections: list[tuple]) -> bytes:
    document = Document()
    for kind, value in sections:
        if kind == "table":
            table = document.add_table(rows=len(value), cols=len(value[0]))
            table.style = "Table Grid"
            for row_index, row in enumerate(value):
                for column, text in enumerate(row):
                    cell = table.cell(row_index, column)
                    cell.text = safe_text(text)
                    if row_index == 0:
                        for run in cell.paragraphs[0].runs:
                            run.bold = True
            document.add_paragraph("")
            continue
        value = safe_text(value)
        if kind == "title":
            document.add_heading(value, level=0)
        elif kind == "heading":
            document.add_heading(value, level=2)
        elif kind == "bullet":
            document.add_paragraph(value, style="List Bullet")
        else:
            document.add_paragraph(value)
    result = BytesIO()
    document.save(result)
    return result.getvalue()


def render_pdf(sections: list[tuple]) -> bytes:
    result = BytesIO()
    document = SimpleDocTemplate(result, pagesize=A4, title="Threat model report", leftMargin=36, rightMargin=36)
    styles = getSampleStyleSheet()
    styles["BodyText"].spaceAfter = 7
    styles["Heading2"].textColor = colors.HexColor("#17375e")
    cell_style = ParagraphStyle("Cell", parent=styles["BodyText"], fontSize=7.5, leading=9, spaceAfter=0)
    story = []
    for kind, value in sections:
        if kind == "table":
            data = [[Paragraph(escape(safe_text(text)), cell_style) for text in row] for row in value]
            widths = [0.04, 0.24, 0.15, 0.11, 0.09, 0.27, 0.10]
            table = Table(data, colWidths=[document.width * width for width in widths], repeatRows=1)
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe7f1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.extend([table, Spacer(1, 10)])
            continue
        value = safe_text(value)
        if kind == "bullet":
            story.append(Paragraph(escape(value), styles["BodyText"], bulletText="•"))
            continue
        style = styles["Title" if kind == "title" else "Heading2" if kind == "heading" else "BodyText"]
        story.append(Paragraph(escape(value), style))
        if kind == "heading":
            story.append(Spacer(1, 5))
    document.build(story)
    return result.getvalue()
