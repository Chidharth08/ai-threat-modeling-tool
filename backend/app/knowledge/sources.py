import json
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .models import (
    Dataset,
    KnowledgeRecord,
    KnowledgeRelationship,
    ParsedDataset,
    RecordType,
)


ATTACK_VERSION = "20.1"
ATLAS_VERSION = "2026.10"
CAPEC_VERSION = "3.9"
CWE_VERSION = "5.0"


class KnowledgeSourceError(ValueError):
    """A pinned upstream source cannot be normalized safely."""


def _normalized_text(element: ElementTree.Element | None) -> str:
    if element is None:
        return ""
    return " ".join("".join(element.itertext()).split())


def _load_stix_bundle(path: Path) -> list[dict[str, Any]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise KnowledgeSourceError(f"Cannot read STIX bundle: {path.name}") from error
    if not isinstance(payload, dict) or payload.get("type") != "bundle":
        raise KnowledgeSourceError("Expected a STIX bundle object")
    objects = payload.get("objects")
    if not isinstance(objects, list) or not all(isinstance(item, dict) for item in objects):
        raise KnowledgeSourceError("STIX bundle objects must be a list of objects")
    return objects


def _collection_version(objects: list[dict[str, Any]], expected: str) -> str:
    versions = {
        item.get("x_mitre_version")
        for item in objects
        if item.get("type") == "x-mitre-collection" and item.get("x_mitre_version")
    }
    if versions and versions != {expected}:
        found = ", ".join(sorted(str(value) for value in versions))
        raise KnowledgeSourceError(
            f"Source release mismatch: expected {expected}, found {found}"
        )
    return expected


def _external_id(item: dict[str, Any], source_name: str) -> str | None:
    references = item.get("external_references", [])
    if not isinstance(references, list):
        return None
    for reference in references:
        if (
            isinstance(reference, dict)
            and reference.get("source_name") == source_name
            and isinstance(reference.get("external_id"), str)
        ):
            return reference["external_id"].strip()
    return None


def _has_external_source(item: dict[str, Any], source_name: str) -> bool:
    references = item.get("external_references", [])
    return isinstance(references, list) and any(
        isinstance(reference, dict) and reference.get("source_name") == source_name
        for reference in references
    )


def _parse_technique_stix(
    path: Path,
    *,
    dataset: Dataset,
    source_name: str,
    expected_version: str,
) -> ParsedDataset:
    objects = _load_stix_bundle(path)
    source_version = _collection_version(objects, expected_version)
    records: list[KnowledgeRecord] = []
    records_by_id: dict[str, KnowledgeRecord] = {}
    for item in objects:
        if item.get("type") != "attack-pattern":
            continue
        if (
            dataset is Dataset.ATLAS
            and _has_external_source(item, "mitre-attack")
            and not _has_external_source(item, "mitre-atlas")
        ):
            raise KnowledgeSourceError(
                "Expected the ATLAS-only STIX export; found an Enterprise ATT&CK technique"
            )
        external_id = _external_id(item, source_name)
        if not external_id:
            continue
        name = item.get("name")
        description = item.get("description")
        source_object_id = item.get("id")
        if not all(isinstance(value, str) and value.strip() for value in (name, description, source_object_id)):
            raise KnowledgeSourceError(
                f"Technique {external_id} is missing a required descriptive field"
            )
        revoked = bool(item.get("revoked", False))
        deprecated = bool(item.get("x_mitre_deprecated", False))
        record = KnowledgeRecord(
            dataset=dataset,
            external_id=external_id,
            name=name.strip(),
            description=" ".join(description.split()),
            record_type=RecordType.TECHNIQUE,
            active=not revoked and not deprecated,
            revoked=revoked,
            source_version=source_version,
            source_object_id=source_object_id,
        )
        existing = records_by_id.get(external_id)
        if existing is not None:
            if existing != record:
                raise KnowledgeSourceError(
                    f"duplicate conflicting external ID {external_id}"
                )
            continue
        records_by_id[external_id] = record
        records.append(record)
    if not records:
        raise KnowledgeSourceError(
            f"Pinned {dataset.value} source contains no usable technique records"
        )
    object_ids = {record.source_object_id: record.logical_id for record in records}
    relationships: list[KnowledgeRelationship] = []
    seen_relationships: set[tuple[str, str, str]] = set()
    for item in objects:
        if item.get("type") != "relationship":
            continue
        relationship_type = item.get("relationship_type")
        source_id = object_ids.get(item.get("source_ref"))
        target_id = object_ids.get(item.get("target_ref"))
        if (
            relationship_type not in {"subtechnique-of", "related-to"}
            or source_id is None
            or target_id is None
        ):
            continue
        key = (source_id, target_id, relationship_type)
        if key not in seen_relationships:
            seen_relationships.add(key)
            relationships.append(KnowledgeRelationship(*key))
    return ParsedDataset(
        dataset=dataset,
        source_version=source_version,
        records=records,
        relationships=relationships,
    )


def parse_attack_stix(path: Path) -> ParsedDataset:
    return _parse_technique_stix(
        path,
        dataset=Dataset.ATTACK,
        source_name="mitre-attack",
        expected_version=ATTACK_VERSION,
    )


def parse_atlas_stix(path: Path) -> ParsedDataset:
    return _parse_technique_stix(
        path,
        dataset=Dataset.ATLAS,
        source_name="mitre-atlas",
        expected_version=ATLAS_VERSION,
    )


def _load_xml(path: Path) -> ElementTree.Element:
    try:
        return ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError) as error:
        raise KnowledgeSourceError(f"Cannot read XML catalog: {path.name}") from error


def _require_version(root: ElementTree.Element, expected: str) -> str:
    version = root.get("Version")
    if version != expected:
        raise KnowledgeSourceError(
            f"Source release mismatch: expected {expected}, found {version or 'none'}"
        )
    return version


def parse_capec_xml(path: Path) -> ParsedDataset:
    root = _load_xml(path)
    source_version = _require_version(root, CAPEC_VERSION)
    records: list[KnowledgeRecord] = []
    skipped_record_ids: list[str] = []
    for item in root.findall(".//{*}Attack_Pattern"):
        raw_id = item.get("ID", "").strip()
        external_id = f"CAPEC-{raw_id}"
        name = item.get("Name", "").strip()
        description = _normalized_text(item.find("{*}Description"))
        status = item.get("Status", "").strip().lower()
        if not raw_id or not name:
            raise KnowledgeSourceError("CAPEC record is missing a required field")
        if not description:
            skipped_record_ids.append(external_id)
            continue
        inactive = status in {"deprecated", "obsolete"}
        records.append(
            KnowledgeRecord(
                dataset=Dataset.CAPEC,
                external_id=external_id,
                name=name,
                description=description,
                record_type=RecordType.ATTACK_PATTERN,
                active=not inactive,
                revoked=inactive,
                source_version=source_version,
                source_object_id=external_id,
            )
        )
    relationships: list[KnowledgeRelationship] = []
    known_ids = {record.external_id for record in records}
    for item in root.findall(".//{*}Attack_Pattern"):
        source = f"CAPEC-{item.get('ID', '').strip()}"
        for related in item.findall(".//{*}Related_Attack_Pattern"):
            target = f"CAPEC-{related.get('CAPEC_ID', '').strip()}"
            if source in known_ids and target in known_ids:
                relationships.append(
                    KnowledgeRelationship(
                        f"capec:{source}",
                        f"capec:{target}",
                        _relationship_name(related.get("Nature")),
                    )
                )
        for related in item.findall(".//{*}Related_Weakness"):
            target_id = related.get("CWE_ID", "").strip()
            if source in known_ids and target_id:
                relationships.append(
                    KnowledgeRelationship(
                        f"capec:{source}",
                        f"cwe:CWE-{target_id}",
                        "related-to",
                    )
                )
    return ParsedDataset(
        dataset=Dataset.CAPEC,
        source_version=source_version,
        records=records,
        relationships=_unique_relationships(relationships),
        skipped_record_ids=skipped_record_ids,
    )


def parse_cwe_xml(path: Path) -> ParsedDataset:
    root = _load_xml(path)
    source_version = _require_version(root, CWE_VERSION)
    records: list[KnowledgeRecord] = []
    skipped_record_ids: list[str] = []
    for item in root.findall(".//{*}Weakness"):
        raw_id = item.get("ID", "").strip()
        external_id = f"CWE-{raw_id}"
        name = item.get("Name", "").strip()
        description = _normalized_text(item.find("{*}Description"))
        status = item.get("Status", "").strip().lower()
        if not raw_id or not name:
            raise KnowledgeSourceError("CWE record is missing a required field")
        if not description:
            skipped_record_ids.append(external_id)
            continue
        inactive = status in {"deprecated", "obsolete"}
        records.append(
            KnowledgeRecord(
                dataset=Dataset.CWE,
                external_id=external_id,
                name=name,
                description=description,
                record_type=RecordType.WEAKNESS,
                active=not inactive,
                revoked=inactive,
                source_version=source_version,
                source_object_id=external_id,
            )
        )
    relationships: list[KnowledgeRelationship] = []
    known_ids = {record.external_id for record in records}
    for item in root.findall(".//{*}Weakness"):
        source = f"CWE-{item.get('ID', '').strip()}"
        for related in item.findall(".//{*}Related_Weakness"):
            target = f"CWE-{related.get('CWE_ID', '').strip()}"
            if source in known_ids and target in known_ids:
                relationships.append(
                    KnowledgeRelationship(
                        f"cwe:{source}",
                        f"cwe:{target}",
                        _relationship_name(related.get("Nature")),
                    )
                )
    return ParsedDataset(
        dataset=Dataset.CWE,
        source_version=source_version,
        records=records,
        relationships=_unique_relationships(relationships),
        skipped_record_ids=skipped_record_ids,
    )


def _relationship_name(value: str | None) -> str:
    if not value:
        return "related-to"
    result: list[str] = []
    for index, character in enumerate(value.strip()):
        if character.isupper() and index and value[index - 1].islower():
            result.append("-")
        result.append(character.lower() if character.isalnum() else "-")
    return "-".join(part for part in "".join(result).split("-") if part)


def _unique_relationships(
    relationships: list[KnowledgeRelationship],
) -> list[KnowledgeRelationship]:
    unique: dict[tuple[str, str, str], KnowledgeRelationship] = {}
    for item in relationships:
        key = (item.source_logical_id, item.target_logical_id, item.relationship_type)
        unique.setdefault(key, item)
    return [unique[key] for key in sorted(unique)]
