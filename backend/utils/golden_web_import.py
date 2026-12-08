"""Convert and import the supplied web golden DFD for a live evaluation run."""

from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from app.dfd import validate_authoritative_dfd
from app.main import now_iso
from app.config import Settings
from app.evaluation import build_run


ACTOR_ZONES = {
    "end-user": "user-endpoint",
    "platform-admin": "control-plane",
    "malicious-website": "public-internet",
}


def _provenance() -> dict:
    return {"origin": "user_added", "rationale": "Imported from the supplied golden DFD.",
            "evidence": [], "confidence": "not_applicable"}


def convert_golden_web_dfd(golden: dict, *, project_id: str) -> dict:
    """Keep source node/flow IDs; represent each source trust zone as a member group."""
    if golden.get("system_id") != "web-ephemeral-browser" or golden.get("system_type") != "web_application":
        raise ValueError("This converter accepts only the supplied web ephemeral browser system")
    source = golden["dfd"]
    nodes: list[dict] = []
    zone_members: dict[str, list[str]] = {}
    for key, kind in (("actors", "external_entity"), ("components", "process"), ("data_stores", "data_store")):
        for item in source[key]:
            zone = item.get("zone") or ACTOR_ZONES.get(item["id"])
            if not zone:
                raise ValueError(f"Missing zone for golden node {item['id']}")
            zone_members.setdefault(zone, []).append(item["id"])
            nodes.append({
                "id": item["id"], "kind": kind, "name": item["name"],
                "description": item.get("description") or f"{item['name']} in the {zone} zone.",
                "is_ai_component": False, "provenance": _provenance(),
            })
    name_by_id = {item["id"]: item["name"] for item in nodes}
    flows = [{
        "id": item["id"],
        "name": f"{name_by_id[item['from']]} to {name_by_id[item['to']]}",
        "description": item["description"],
        "source_node_id": item["from"], "target_node_id": item["to"],
        "data_items": [], "protocol": "", "provenance": _provenance(),
    } for item in source["data_flows"]]
    adjacency: dict[str, set[str]] = {zone: set() for zone in zone_members}
    for crossing in source["trust_boundaries"]:
        left, right = crossing["between"]
        if left not in adjacency or right not in adjacency:
            raise ValueError(f"Golden trust-zone crossing has an unknown zone: {left}, {right}")
        adjacency[left].add(right)
        adjacency[right].add(left)
    boundaries = [{
        "id": f"zone-{zone}", "name": zone.replace("-", " ").title() + " Zone",
        "description": f"Trust zone {zone}; crossing boundaries with: {', '.join(sorted(adjacency[zone])) or 'none'}.",
        "member_node_ids": sorted(members), "provenance": _provenance(),
    } for zone, members in sorted(zone_members.items())]
    dfd = {
        "schema_version": "0.2.0", "project_id": project_id,
        "dfd_id": str(uuid4()), "dfd_version": 1, "status": "approved",
        "approved_at": now_iso(),
        "title": golden["title"], "system_types": ["web"],
        "source_documents": [],
        "nodes": nodes, "data_flows": flows, "trust_boundaries": boundaries,
        "assumptions": [],
    }
    validate_authoritative_dfd(dfd, [])
    return dfd


def load_golden(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def build_target_map(threats: list[dict], dfd: dict, golden: dict) -> dict[str, list[str]]:
    """Propose alignment for nodes, flows, and zone groups; human review follows.

    A node that no golden threat names (an actor or data store) aligns with the labelled
    components it exchanges data flows with, so its threats can still be judged.
    """
    gold_targets = {target for item in golden["golden_threats"] for target in item["targets"]}
    flows = {item["id"]: item for item in dfd["data_flows"]}
    boundaries = {item["id"]: item for item in dfd["trust_boundaries"]}
    neighbors: dict[str, set[str]] = {}
    for flow in dfd["data_flows"]:
        neighbors.setdefault(flow["source_node_id"], set()).add(flow["target_node_id"])
        neighbors.setdefault(flow["target_node_id"], set()).add(flow["source_node_id"])

    def node_alignment(node_id: str) -> set[str]:
        if node_id in gold_targets:
            return {node_id}
        return neighbors.get(node_id, set()) & gold_targets

    result = {}
    for threat in threats:
        target_id = threat["target_id"]
        if target_id in flows:
            aligned = {flows[target_id]["source_node_id"], flows[target_id]["target_node_id"]} & gold_targets
        elif target_id in boundaries:
            aligned = set().union(*(node_alignment(node) for node in boundaries[target_id]["member_node_ids"]))
        else:
            aligned = node_alignment(target_id)
        result[target_id] = sorted(aligned)
    return result


def prepare_web_project(client, golden: dict) -> tuple[dict, dict]:
    """Create a project and store the supplied golden DFD as approved, with no upload."""
    def require(response):
        if response.status_code >= 400:
            raise RuntimeError(f"Web evaluation setup failed ({response.status_code}): {response.text[:500]}")
        return response.json()

    project = require(client.post("/api/projects", json={"name": f"Evaluation: {golden['title']}"}))
    project_id = project["id"]
    require(client.put(f"/api/projects/{project_id}/settings", json={
        "system_types": ["web"], "frameworks": ["stride", "mitre_attack"],
    }))
    require(client.post(f"/api/projects/{project_id}/cloud-consent", json={
        "provider": "openrouter", "acknowledged": True,
    }))
    dfd = convert_golden_web_dfd(golden, project_id=project_id)
    client.app.state.database.save_dfd(project_id, dfd, {"positions": {}}, now_iso())
    return require(client.get(f"/api/projects/{project_id}")), dfd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import and run the web golden DFD")
    parser.add_argument("--golden", type=Path, default=Path("evaluation/golden_dataset/systems/web_ephemeral_browser/golden.json"))
    parser.add_argument("--artifact-dir", type=Path, default=Path(".data/evaluation/web_ephemeral_browser"))
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--resume", action="store_true", help="Reuse the saved approved project and DFD")
    parser.add_argument("--resume-checkpoint", action="store_true", help="Resume a failed threat generation at its first unfinished stage")
    parser.add_argument("--resume-mapping-effort", choices=("none", "minimal", "low", "medium", "high", "xhigh", "max"))
    parser.add_argument("--resume-mapping-max-tokens", type=int)
    args = parser.parse_args(argv)
    if args.resume_checkpoint and not args.resume:
        parser.error("--resume-checkpoint requires --resume")
    if (args.resume_mapping_effort is not None or args.resume_mapping_max_tokens is not None) and not args.resume_checkpoint:
        parser.error("Mapping override requires --resume-checkpoint")
    from fastapi.testclient import TestClient
    from app.main import create_app

    golden = load_golden(args.golden)
    settings = replace(Settings(), evaluation_capture_dir=Path(".data/evaluation-captures"))
    client = TestClient(create_app(settings))
    if args.resume:
        saved = json.loads((args.artifact_dir / "project.json").read_text(encoding="utf-8"))
        if saved.get("system_id") != golden["system_id"]:
            raise RuntimeError("Saved project belongs to a different golden system")
        project_response = client.get(f"/api/projects/{saved['project_id']}")
        dfd_response = client.get(f"/api/projects/{saved['project_id']}/dfd")
        if project_response.status_code != 200 or dfd_response.status_code != 200:
            raise RuntimeError("Saved evaluation project or DFD is unavailable")
        project = project_response.json()
        dfd = dfd_response.json()["dfd"]
        if dfd["status"] != "approved" or dfd["dfd_id"] != saved["dfd_id"] or dfd["dfd_version"] != saved["dfd_version"]:
            raise RuntimeError("Saved evaluation DFD is no longer the approved golden import")
    else:
        project, dfd = prepare_web_project(client, golden)
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    (args.artifact_dir / "project.json").write_text(json.dumps({
        "project_id": project["id"], "system_id": golden["system_id"],
        "dfd_id": dfd["dfd_id"], "dfd_version": dfd["dfd_version"],
    }, indent=2), encoding="utf-8")
    (args.artifact_dir / "approved-dfd.json").write_text(json.dumps(dfd, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Prepared project {project['id']} with approved DFD {dfd['dfd_id']} v{dfd['dfd_version']}", flush=True)
    if args.prepare_only:
        return 0
    print("Generating grounded threats with the configured primary model...", flush=True)
    generation_params = {"resume_checkpoint": args.resume_checkpoint}
    if args.resume_mapping_effort is not None:
        generation_params["resume_mapping_effort"] = args.resume_mapping_effort
    if args.resume_mapping_max_tokens is not None:
        generation_params["resume_mapping_max_tokens"] = args.resume_mapping_max_tokens
    response = client.post(f"/api/projects/{project['id']}/threats/generate",
                           params=generation_params)
    if response.status_code != 201:
        print(f"Threat generation failed ({response.status_code}): {response.text[:500]}", flush=True)
        return 2
    threat_set = response.json()
    (args.artifact_dir / "threat-set.json").write_text(json.dumps(threat_set, ensure_ascii=False, indent=2), encoding="utf-8")
    capture_path = settings.evaluation_capture_dir / f"{threat_set['threat_set_id']}.json"
    capture = json.loads(capture_path.read_text(encoding="utf-8"))
    run = build_run(threat_set, capture, system_id=golden["system_id"], split="test",
                    fallback_used=threat_set["model"] != settings.openrouter_model)
    (args.artifact_dir / "run.json").write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8")
    target_map = build_target_map(threat_set["threats"], dfd, golden)
    (args.artifact_dir / "target-map.json").write_text(json.dumps(target_map, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Published {len(threat_set['threats'])} threats with {threat_set['model']}.", flush=True)
    print(f"Saved run and target alignment under {args.artifact_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
