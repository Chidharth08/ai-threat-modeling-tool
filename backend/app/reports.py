"""Point-in-time human-reviewed threat reports."""

from html import escape
from io import BytesIO

from docx import Document
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def safe_text(value: str) -> str:
    """Keep untrusted text printable in both XML-based report formats."""
    return "".join(
        char if char in "\t\n\r" or 0x20 <= ord(char) <= 0xD7FF
        or 0xE000 <= ord(char) <= 0xFFFD or 0x10000 <= ord(char) <= 0x10FFFF
        else " "
        for char in value
    )


def report_sections(project: dict, threat_set: dict, current_dfd: dict | None) -> list[tuple[str, str]]:
    threats = threat_set["threats"]
    counts = {status: sum(t["review_status"] == status for t in threats) for status in ("accepted", "edited", "rejected", "unreviewed")}
    matching_dfd = current_dfd and current_dfd["dfd_id"] == threat_set["dfd_id"] and current_dfd["dfd_version"] == threat_set["dfd_version"]
    names = {}
    if matching_dfd:
        for collection in ("nodes", "data_flows", "trust_boundaries"):
            names.update((item["id"], item["name"]) for item in current_dfd[collection])
    sections = [
        ("title", "Threat model report"),
        ("body", f"Project: {project['name']}"),
        ("body", f"DFD ID: {threat_set['dfd_id']} | DFD version {threat_set['dfd_version']}"),
        ("body", f"Generated: {threat_set['created_at']} | Model: {threat_set['model']} via {threat_set['provider']}"),
        ("body", "Stale threat set: Yes" if threat_set.get("stale") else "Stale threat set: No"),
        ("body", f"Accepted: {counts['accepted']} | Edited: {counts['edited']} | Rejected: {counts['rejected']} | Unreviewed: {counts['unreviewed']}"),
        ("body", "This report includes accepted and edited threats only."),
    ]
    included = [t for t in threats if t["review_status"] in ("accepted", "edited")]
    if not included:
        sections.append(("body", "No accepted or edited threats to report."))
    for index, threat in enumerate(included, 1):
        target = f"{names.get(threat['target_id'], threat['target_id'])} ({threat['target_type']}; ID {threat['target_id']})"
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
        for evidence in threat["knowledge_evidence"]:
            sections.append(("body", f"Evidence: {evidence['dataset']} {evidence['external_id']} — {evidence['name']}"))
        for decision in threat["mapping_decisions"]:
            ids = ", ".join(decision["technique_ids"]) if decision["status"] == "mapped" else "No defensible mapping"
            sections.append(("body", f"{decision['framework']}: {ids}. {decision['reason']}"))
        if threat.get("review_notes"):
            sections.append(("body", f"Reviewer notes: {threat['review_notes']}"))
    return sections


def render_docx(sections: list[tuple[str, str]]) -> bytes:
    document = Document()
    for kind, value in sections:
        value = safe_text(value)
        if kind == "title":
            document.add_heading(value, level=0)
        elif kind == "heading":
            document.add_heading(value, level=2)
        else:
            document.add_paragraph(value)
    result = BytesIO()
    document.save(result)
    return result.getvalue()


def render_pdf(sections: list[tuple[str, str]]) -> bytes:
    result = BytesIO()
    document = SimpleDocTemplate(result, pagesize=A4, title="Threat model report", leftMargin=42, rightMargin=42)
    styles = getSampleStyleSheet()
    styles["BodyText"].spaceAfter = 7
    styles["Heading2"].textColor = colors.HexColor("#17375e")
    story = []
    for kind, value in sections:
        value = safe_text(value)
        style = styles["Title" if kind == "title" else "Heading2" if kind == "heading" else "BodyText"]
        story.append(Paragraph(escape(value), style))
        if kind == "heading":
            story.append(Spacer(1, 5))
    document.build(story)
    return result.getvalue()
