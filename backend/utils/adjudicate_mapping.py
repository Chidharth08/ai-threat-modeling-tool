"""Prepare and score human mapping judgments on the frozen 19-case replay.

All inputs and outputs live under ignored .data/. Scoring makes no API calls.
"""

import argparse
import json
from pathlib import Path


MODELS = ("openai/gpt-5.4-mini", "openai/gpt-5.4")
VERDICTS = {"acceptable", "unacceptable", "unreviewed"}


def prepare(frozen: dict) -> dict:
    cases = []
    for case in frozen["cases"]:
        label = case["label"]
        ids = {item["external_id"] for item in case["techniques"]}
        verdicts = {item["external_id"]: "unreviewed" for item in case["techniques"]}
        for technique_id in label["acceptable"]:
            if technique_id in ids:
                verdicts[technique_id] = "acceptable"
        for technique_id in label["excluded"]:
            if technique_id in ids:
                verdicts[technique_id] = "unacceptable"
        cases.append({
            "number": case["number"], "title": case["title"], "scenario": case["scenario"],
            "status": "provisional" if label["status"] == "clear" else "pending",
            "reviewer": "", "expected_no_mapping": not bool(label["acceptable"]) if label["status"] == "clear" else None,
            "rationale": label["rationale"] if label["status"] == "clear" else "",
            "verdicts": verdicts,
            "missing_acceptable_ids": sorted(set(label["acceptable"]) - ids),
        })
    return {"source_threat_set_id": frozen["source_threat_set_id"],
            "snapshot_id": frozen["snapshot_id"], "cases": cases}


def evaluate(frozen: dict, review: dict, summaries: dict, replays: dict) -> dict:
    if (review["source_threat_set_id"], review["snapshot_id"]) != (frozen["source_threat_set_id"], frozen["snapshot_id"]):
        raise ValueError("Review identity differs from frozen evidence")
    if len(review["cases"]) != len(frozen["cases"]):
        raise ValueError("Review case count differs from frozen evidence")
    reviewed, pending, retrieval_misses = [], [], []
    for source, case in zip(frozen["cases"], review["cases"]):
        number = source["number"]
        ids = {item["external_id"] for item in source["techniques"]}
        if (case["number"], case["scenario"]) != (number, source["scenario"]):
            raise ValueError(f"Case {number} differs from frozen scenario")
        if set(case["verdicts"]) != ids or set(case["verdicts"].values()) - VERDICTS:
            raise ValueError(f"Case {number} verdict IDs or values differ from shortlist")
        if case["status"] != "reviewed":
            pending.append(number)
            continue
        if "unreviewed" in case["verdicts"].values():
            raise ValueError(f"Case {number} has unreviewed techniques")
        if not case["reviewer"].strip() or not case["rationale"].strip():
            raise ValueError(f"Case {number} needs reviewer and rationale")
        if not isinstance(case["expected_no_mapping"], bool):
            raise ValueError(f"Case {number} needs expected_no_mapping")
        missing = case["missing_acceptable_ids"]
        if len(missing) != len(set(missing)) or set(missing) & ids:
            raise ValueError(f"Case {number} has invalid missing acceptable IDs")
        has_acceptable = "acceptable" in case["verdicts"].values() or bool(missing)
        if case["expected_no_mapping"] == has_acceptable:
            raise ValueError(f"Case {number} no-mapping decision conflicts with acceptable IDs")
        if missing:
            retrieval_misses.append(number)
        reviewed.append(case)
    models = {}
    for model in MODELS:
        summary, replay = summaries[model], replays[model]
        if (summary["model"], summary["source_threat_set_id"], summary["snapshot_id"]) != (
            model, frozen["source_threat_set_id"], frozen["snapshot_id"]
        ) or len(replay) != len(frozen["cases"]):
            raise ValueError(f"{model} replay differs from frozen evidence")
        outcomes = []
        for case in reviewed:
            number = case["number"]
            result = replay[number - 1]
            if result["number"] != number:
                raise ValueError(f"{model} case order differs from frozen evidence")
            selected = set(result["new_attack_ids"])
            unknown = selected - set(case["verdicts"])
            if unknown:
                raise ValueError(f"{model} selected out-of-shortlist IDs in case {number}")
            acceptable = sorted(i for i in selected if case["verdicts"][i] == "acceptable")
            unacceptable = sorted(i for i in selected if case["verdicts"][i] == "unacceptable")
            available = "acceptable" in case["verdicts"].values()
            correct = (
                not selected if case["expected_no_mapping"] else
                (bool(acceptable) and not unacceptable) if available else None
            )
            outcomes.append({"number": number, "selected": sorted(selected),
                             "acceptable_selected": acceptable, "unacceptable_selected": unacceptable,
                             "correct": correct})
        models[model] = {
            "validation_error": summary["validation_error"],
            "assessable_cases": sum(item["correct"] is not None for item in outcomes),
            "correct_cases": sum(item["correct"] is True for item in outcomes),
            "acceptable_selected": sum(len(item["acceptable_selected"]) for item in outcomes),
            "unacceptable_selected": sum(len(item["unacceptable_selected"]) for item in outcomes),
            "case_results": outcomes,
        }
    return {"reviewed_cases": len(reviewed), "pending_cases": pending,
            "retrieval_miss_cases": retrieval_misses, "models": models}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--prepare", action="store_true")
    action.add_argument("--show", type=int, metavar="CASE_NUMBER")
    action.add_argument("--score", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2] / ".data"
    frozen = json.loads((root / "mapping-frozen.json").read_text(encoding="utf-8"))
    review_path = root / "mapping-adjudication.json"
    if args.prepare:
        if review_path.exists():
            raise SystemExit(f"Review already exists; preserving your edits: {review_path}")
        review_path.write_text(json.dumps(prepare(frozen), indent=2), encoding="utf-8")
        print(f"Prepared {len(frozen['cases'])} cases: {review_path}")
        return
    review = json.loads(review_path.read_text(encoding="utf-8"))
    summaries = {model: json.loads((root / f"mapping-frozen-{model.split('/')[-1]}-summary.json").read_text(encoding="utf-8")) for model in MODELS}
    replays = {model: json.loads((root / f"mapping-frozen-{model.split('/')[-1]}-replay.json").read_text(encoding="utf-8")) for model in MODELS}
    if args.show is not None:
        if not 1 <= args.show <= len(review["cases"]):
            raise SystemExit("Case number is out of range")
        case = review["cases"][args.show - 1]
        print(f"Case {case['number']}: {case['title']}\n{case['scenario']}\nStatus: {case['status']}")
        votes = {model: set(replays[model][args.show - 1]["new_attack_ids"]) for model in MODELS}
        for item in frozen["cases"][args.show - 1]["techniques"]:
            technique_id = item["external_id"]
            selected_by = [model for model in MODELS if technique_id in votes[model]]
            print(f"{technique_id} {item['name']} [{case['verdicts'][technique_id]}] selected_by={selected_by}\n  {item['description'][:350]}")
        return
    report = evaluate(frozen, review, summaries, replays)
    output = root / "mapping-adjudication-report.json"
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Scored {report['reviewed_cases']}/{len(review['cases'])} reviewed cases; pending: {report['pending_cases']}")
    print(f"Retrieval misses in reviewed cases: {report['retrieval_miss_cases']}")
    for model, result in report["models"].items():
        print(f"{model}: correct={result['correct_cases']}/{result['assessable_cases']} assessable, "
              f"unacceptable_selected={result['unacceptable_selected']}, validation_error={result['validation_error']}")
    print(f"Detailed report: {output}")


if __name__ == "__main__":
    main()
