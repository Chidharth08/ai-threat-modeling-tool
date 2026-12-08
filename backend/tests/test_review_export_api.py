from copy import deepcopy
from io import BytesIO

from docx import Document
from pypdf import PdfReader
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import GraphSearchRecord

from test_threat_api import ApiProvider, client_for, configured_project


def setup_set(tmp_path):
    client = client_for(tmp_path, ApiProvider())
    project, _ = configured_project(client)
    generated = client.post(f"/api/projects/{project['id']}/threats/generate")
    assert generated.status_code == 201
    return client, project, generated.json()


def test_review_persists_and_bulk_update_is_atomic(tmp_path):
    client, project, original = setup_set(tmp_path)
    second = deepcopy(original["threats"][0])
    second["threat_id"] = "second-threat"
    second["title"] = "Second threat"
    original["threats"].append(second)
    client.app.state.database.replace_threat_set(original)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"

    invalid = client.post(base + "/review", json={
        "threat_ids": [original["threats"][0]["threat_id"], "missing"],
        "decision": "accepted",
    })
    assert invalid.status_code == 422
    assert all(t["review_status"] == "unreviewed" for t in client.get(base).json()["threats"])

    reviewed = client.post(base + "/review", json={
        "threat_ids": [t["threat_id"] for t in original["threats"]],
        "decision": "accepted", "notes": "Checked evidence",
    })
    assert reviewed.status_code == 200
    client.close()
    reopened = client_for(tmp_path, ApiProvider())
    assert [t["review_status"] for t in reopened.get(base).json()["threats"]] == ["accepted", "accepted"]
    assert all(t["review_notes"] == "Checked evidence" for t in reopened.get(base).json()["threats"])


def test_edit_revalidates_risk_and_mapping_without_partial_save(tmp_path):
    client, project, original = setup_set(tmp_path)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    threat_id = original["threats"][0]["threat_id"]
    bad_risk = client.post(base + "/review", json={
        "threat_ids": [threat_id], "decision": "edited",
        "edited_threat": {"risk": {"likelihood": 2, "impact": 3, "score": 9, "rationale": "Test"}},
    })
    assert bad_risk.status_code == 422
    invented = client.post(base + "/review", json={
        "threat_ids": [threat_id], "decision": "edited",
        "edited_threat": {"mapping_decisions": [{
            "framework": "mitre_attack", "status": "mapped",
            "technique_ids": ["T9999"], "reason": "Unsupported",
        }]},
    })
    assert invented.status_code == 422
    assert client.get(base).json()["threats"][0]["review_status"] == "unreviewed"

    good = client.post(base + "/review", json={
        "threat_ids": [threat_id], "decision": "edited", "notes": "Clarified",
        "edited_threat": {"title": "Clarified caller spoofing"},
    })
    assert good.status_code == 200
    assert good.json()["threats"][0]["review_status"] == "edited"
    assert good.json()["threats"][0]["title"] == "Clarified caller spoofing"


def test_pdf_docx_and_json_export_reviewed_view(tmp_path):
    client, project, original = setup_set(tmp_path)
    second = deepcopy(original["threats"][0])
    second["threat_id"] = "second-threat"
    second["title"] = "Excluded threat"
    second["review_status"] = "rejected"
    first = original["threats"][0]
    first["review_status"] = "accepted"
    original["threats"].append(second)
    client.app.state.database.replace_threat_set(original)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"

    docx = client.get(base + "/export.docx")
    pdf = client.get(base + "/export.pdf")
    threat_json = client.get(base + "/export.json")
    dfd_json = client.get(f"/api/projects/{project['id']}/dfd/export.json")
    assert all(response.status_code == 200 for response in (docx, pdf, threat_json, dfd_json))
    docx_text = "\n".join(p.text for p in Document(BytesIO(docx.content)).paragraphs)
    pdf_text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.content)).pages)
    for text in (docx_text, pdf_text):
        assert "Spoofed caller" in text
        assert "Excluded threat" not in text
        assert "Rejected: 1" in text
        assert "DFD version 1" in text
    assert threat_json.json()["threats"][1]["title"] == "Excluded threat"
    assert dfd_json.json()["dfd_version"] == 1
    assert pdf.headers["content-type"] == "application/pdf"
    assert "wordprocessingml.document" in docx.headers["content-type"]


def test_supplementary_risk_survives_reopen_and_can_be_cleared(tmp_path):
    client, project, original = setup_set(tmp_path)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    threat_id = original["threats"][0]["threat_id"]
    factors = {key: 4 for key in ("damage", "reproducibility", "exploitability", "affected_users", "discoverability")}
    payload = {"threat_ids": [threat_id], "decision": "edited", "edited_threat": {
        "extensions": {"risk_assessment": {"method": "dread", "factors": factors}},
    }}
    saved = client.post(base + "/review", json=payload)
    assert saved.status_code == 200
    assert saved.json()["threats"][0]["extensions"]["risk_assessment"]["mean"] == 4
    client.close()

    reopened = client_for(tmp_path, ApiProvider())
    payload["edited_threat"]["extensions"]["risk_assessment"] = reopened.get(base).json()["threats"][0]["extensions"]["risk_assessment"]
    assert reopened.post(base + "/review", json=payload).status_code == 200
    payload["edited_threat"]["extensions"]["risk_assessment"] = None
    cleared = reopened.post(base + "/review", json=payload)
    assert cleared.status_code == 200
    assert "risk_assessment" not in cleared.json()["threats"][0]["extensions"]


def test_mapping_edit_requires_stored_evidence_and_current_graph(tmp_path):
    client, project, original = setup_set(tmp_path)
    threat = original["threats"][0]
    threat["knowledge_evidence"].append({"dataset": "attack", "external_id": "T1001", "name": "Technique"})
    client.app.state.database.replace_threat_set(original)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    payload = {"threat_ids": [threat["threat_id"]], "decision": "edited", "edited_threat": {
        "mapping_decisions": [{"framework": "mitre_attack", "status": "mapped", "technique_ids": ["T1001"], "reason": "Grounded"}],
    }}
    invalid = client.post(base + "/review", json=payload)
    assert invalid.status_code == 422
    assert client.get(base).json()["threats"][0]["review_status"] == "unreviewed"

    class ActiveGraph:
        def resolve_mapping_target(self, framework, external_id):
            return GraphSearchRecord(
                logical_id="attack:T1001", dataset=Dataset.ATTACK, external_id="T1001",
                name="Technique", description="Example", record_type=RecordType.TECHNIQUE,
                active=True, revoked=False, source_version="test", score=1.0,
            )

    client.app.state.graph = ActiveGraph()
    valid = client.post(base + "/review", json=payload)
    assert valid.status_code == 200
    assert valid.json()["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]

    class BrokenGraph:
        def resolve_mapping_target(self, framework, external_id):
            raise OSError("down")

    client.app.state.graph = BrokenGraph()
    payload["edited_threat"]["mapping_decisions"][0]["reason"] = "Updated mapping reason"
    unavailable = client.post(base + "/review", json=payload)
    assert unavailable.status_code == 503
    assert client.get(base).json()["threats"][0]["mapping_decisions"][0]["technique_ids"] == ["T1001"]
    text_only = client.post(base + "/review", json={
        "threat_ids": [threat["threat_id"]], "decision": "edited",
        "edited_threat": {"title": "Clarified while graph is down"},
    })
    assert text_only.status_code == 200


def test_stale_set_report_is_labeled_and_uses_target_id(tmp_path):
    client, project, original = setup_set(tmp_path)
    original["threats"][0]["review_status"] = "accepted"
    client.app.state.database.replace_threat_set(original)
    current = client.app.state.database.get_dfd(project["id"])
    changed = deepcopy(current["dfd"])
    changed["dfd_version"] = 2
    changed["nodes"][0]["name"] = "Different current name"
    client.app.state.database.save_dfd(project["id"], changed, current["layout"], "2026-12-03T00:00:00Z")
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    text = "\n".join(p.text for p in Document(BytesIO(client.get(base + "/export.docx").content)).paragraphs)
    assert "Stale threat set: Yes" in text
    assert "Different current name" not in text
    assert "ID p1" in text


def test_invalid_supplement_and_malformed_mapping_do_not_save(tmp_path):
    client, project, original = setup_set(tmp_path)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    threat_id = original["threats"][0]["threat_id"]
    for changes in (
        {"extensions": {"risk_assessment": {"method": "cvss", "score": 11}}},
        {"mapping_decisions": [{"framework": "mitre_attack", "status": "mapped", "technique_ids": ["T1001"]}]},
        {"title": "   "},
    ):
        response = client.post(base + "/review", json={
            "threat_ids": [threat_id], "decision": "edited", "edited_threat": changes,
        })
        assert response.status_code == 422
    assert client.get(base).json()["threats"][0]["review_status"] == "unreviewed"


def test_report_treats_review_text_as_plain_data(tmp_path):
    client, project, original = setup_set(tmp_path)
    threat = original["threats"][0]
    threat["review_status"] = "accepted"
    threat["title"] = "<script>alert(1)</script>\x00 caller"
    client.app.state.database.replace_threat_set(original)
    base = f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"
    docx = client.get(base + "/export.docx")
    pdf = client.get(base + "/export.pdf")
    assert docx.status_code == pdf.status_code == 200
    docx_text = "\n".join(p.text for p in Document(BytesIO(docx.content)).paragraphs)
    pdf_text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.content)).pages)
    assert "<script>alert(1)</script>" in docx_text
    assert "<script>alert(1)</script>" in pdf_text


class NoGraph:
    """Export must not touch the graph (plan E); any call fails the test."""

    def __getattr__(self, name):
        raise AssertionError(f"export made a graph request: {name}")


def report_text(content, kind):
    if kind == "docx":
        document = Document(BytesIO(content))
        cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
        return "\n".join([p.text for p in document.paragraphs] + cells)
    return "\n".join(page.extract_text() for page in PdfReader(BytesIO(content)).pages)


def mapped_set(tmp_path):
    client, project, original = setup_set(tmp_path)
    first = original["threats"][0]
    first["mapping_decisions"] = [{"framework": "mitre_attack", "status": "mapped",
                                   "technique_ids": ["T1557", "T1040"], "reason": "Interception on the path."}]
    # Mapped IDs are always grounded in the threat's stored evidence, which carries their names.
    first["knowledge_evidence"] = [
        {"dataset": "attack", "external_id": "T1557", "name": "Adversary-in-the-Middle"},
        {"dataset": "attack", "external_id": "T1040", "name": "Network Sniffing"},
    ]
    second = deepcopy(first)
    second.update(threat_id="second-threat", title="Rejected threat", review_status="rejected")
    original["threats"].append(second)
    client.app.state.database.replace_threat_set(original)
    client.app.state.graph = NoGraph()
    return client, f"/api/projects/{project['id']}/threats/{original['threat_set_id']}"


def test_draft_export_lists_every_threat_for_expert_review(tmp_path):
    client, base = mapped_set(tmp_path)
    for kind in ("docx", "pdf"):
        response = client.get(base + f"/export.{kind}", params={"scope": "draft"})
        assert response.status_code == 200
        assert "draft" in response.headers["content-disposition"]
        text = report_text(response.content, kind)
        assert "Threat model draft for expert review" in text
        assert "not been reviewed by a security expert" in text
        assert "Spoofed caller" in text and "Rejected threat" in text
        assert "unreviewed" in text and "rejected" in text
        # One-page overview table, then the mapping with technique names.
        assert "Summary" in text and "ATT&CK" in text
        assert "T1557 Adversary-in-the-Middle; T1040 Network Sniffing" in " ".join(text.split())
        assert "Interception on the path." in text


def test_reviewed_report_keeps_accepted_only_and_gains_summary_and_names(tmp_path):
    client, base = mapped_set(tmp_path)
    threat_set = client.get(base).json()
    threat_set["threats"][0]["review_status"] = "accepted"
    client.app.state.database.replace_threat_set(threat_set)
    text = report_text(client.get(base + "/export.docx").content, "docx")
    assert "Threat model report" in text
    assert "Summary" in text
    assert "T1557 Adversary-in-the-Middle" in text
    assert "Rejected threat" not in text


def test_technique_without_stored_name_is_listed_by_id(tmp_path):
    client, base = mapped_set(tmp_path)
    threat_set = client.get(base).json()
    for threat in threat_set["threats"]:
        threat["knowledge_evidence"] = [item for item in threat["knowledge_evidence"] if item["external_id"] != "T1557"]
    client.app.state.database.replace_threat_set(threat_set)
    response = client.get(base + "/export.docx", params={"scope": "draft"})
    assert response.status_code == 200
    text = report_text(response.content, "docx")
    assert "T1557" in text and "Adversary-in-the-Middle" not in text


def test_unknown_report_scope_is_rejected(tmp_path):
    client, base = mapped_set(tmp_path)
    assert client.get(base + "/export.pdf", params={"scope": "everything"}).status_code == 422


def test_draft_groups_supporting_evidence_under_one_heading(tmp_path):
    client, base = mapped_set(tmp_path)
    threat_set = client.get(base).json()
    threat_set["threats"][0]["knowledge_evidence"] = [
        {"dataset": "capec", "external_id": "CAPEC-94", "name": "Adversary in the Middle (AiTM)"},
        {"dataset": "cwe", "external_id": "CWE-319", "name": "Cleartext Transmission of Sensitive Information"},
    ]
    client.app.state.database.replace_threat_set(threat_set)
    document = Document(BytesIO(client.get(base + "/export.docx", params={"scope": "draft"}).content))
    paragraphs = [(p.style.name, p.text) for p in document.paragraphs]
    heading = paragraphs.index(("Normal", "Supporting knowledge-base entries:"))
    assert paragraphs[heading + 1] == ("List Bullet", "CAPEC-94 Adversary in the Middle (AiTM)")
    assert paragraphs[heading + 2] == ("List Bullet", "CWE-319 Cleartext Transmission of Sensitive Information")
    assert not any(text.startswith("Evidence:") for _, text in paragraphs)
