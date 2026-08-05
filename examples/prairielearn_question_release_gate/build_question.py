"""Build one bounded, synthetic PrairieLearn-shaped v3 question package."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
SPEC_PATH = ROOT / "source_spec.json"
OUTPUT_DIR = ROOT / "generated" / "intervalTimeUnderTension"


def load_spec(path: Path = SPEC_PATH) -> dict[str, Any]:
    spec = json.loads(path.read_text(encoding="utf-8"))
    if spec.get("schema_version") != "candidate.question_intake.v0.2":
        raise ValueError("unsupported schema_version")
    if spec.get("provenance", {}).get("kind") != "synthetic":
        raise ValueError("this bounded proof accepts synthetic content only")

    question = spec.get("question", {})
    model = spec.get("model", {})
    wording = spec.get("wording", {})
    required_question = {"uuid", "title", "topic", "tags", "answer_name", "significant_digits"}
    required_model = {
        "round_choices",
        "rep_choices",
        "eccentric_seconds_choices",
        "pause_seconds_choices",
        "concentric_seconds_choices",
        "formula",
    }
    required_wording = {"scenario", "assumptions", "ask", "safety_note"}
    if required_question - question.keys():
        raise ValueError("question specification is incomplete")
    if required_model - model.keys():
        raise ValueError("model specification is incomplete")
    if required_wording - wording.keys():
        raise ValueError("wording specification is incomplete")
    if model["formula"] != "rounds * reps * (eccentric_s + pause_s + concentric_s)":
        raise ValueError("formula is outside this proof's allowlist")
    for key in required_model - {"formula"}:
        values = model[key]
        if not isinstance(values, list) or not values or not all(isinstance(value, int) for value in values):
            raise ValueError(f"{key} must be a non-empty integer list")
    if not 2 <= int(question["significant_digits"]) <= 5:
        raise ValueError("significant_digits must be between 2 and 5")
    return spec


def render_info(spec: dict[str, Any]) -> str:
    question = spec["question"]
    value = {
        "uuid": question["uuid"],
        "title": question["title"],
        "topic": question["topic"],
        "tags": question["tags"],
        "type": "v3",
    }
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def render_html(spec: dict[str, Any]) -> str:
    question = spec["question"]
    wording = spec["wording"]
    answer_name = question["answer_name"]
    digits = int(question["significant_digits"])
    return f"""<pl-question-panel>
  <p>{wording['scenario']}</p>
  <p>
    The plan has {{{{params.rounds}}}} rounds of {{{{params.reps}}}} repetitions.
    Each repetition uses {{{{params.eccentric_s}}}} seconds for one phase,
    {{{{params.pause_s}}}} seconds for a pause, and {{{{params.concentric_s}}}}
    seconds for the return phase.
  </p>
  <p>{wording['assumptions']} {wording['ask']}</p>
  <p><small>{wording['safety_note']}</small></p>
</pl-question-panel>

<pl-number-input
  answers-name="{answer_name}"
  comparison="sigfig"
  digits="{digits}"
  label="Total programmed movement time"
  suffix="$\\mathrm{{s}}$"
  aria-label="Total programmed movement time in seconds"
></pl-number-input>

<pl-answer-panel>
  <p>Multiply rounds by repetitions and by the sum of the three phase durations.</p>
</pl-answer-panel>
"""


def render_server(spec: dict[str, Any]) -> str:
    model = spec["model"]
    answer_name = spec["question"]["answer_name"]
    rounds = repr(model["round_choices"])
    reps = repr(model["rep_choices"])
    eccentric = repr(model["eccentric_seconds_choices"])
    pause = repr(model["pause_seconds_choices"])
    concentric = repr(model["concentric_seconds_choices"])
    return f'''"""Seeded variant generation for an original synthetic arithmetic question."""

import random


ROUND_CHOICES = {rounds}
REP_CHOICES = {reps}
ECCENTRIC_SECONDS_CHOICES = {eccentric}
PAUSE_SECONDS_CHOICES = {pause}
CONCENTRIC_SECONDS_CHOICES = {concentric}


def generate(data):
    """Populate one deterministic, JSON-serializable question variant."""
    rng = random.Random(int(data["variant_seed"]))
    rounds = rng.choice(ROUND_CHOICES)
    reps = rng.choice(REP_CHOICES)
    eccentric_s = rng.choice(ECCENTRIC_SECONDS_CHOICES)
    pause_s = rng.choice(PAUSE_SECONDS_CHOICES)
    concentric_s = rng.choice(CONCENTRIC_SECONDS_CHOICES)
    total_tut_s = rounds * reps * (eccentric_s + pause_s + concentric_s)

    data["params"]["rounds"] = rounds
    data["params"]["reps"] = reps
    data["params"]["eccentric_s"] = eccentric_s
    data["params"]["pause_s"] = pause_s
    data["params"]["concentric_s"] = concentric_s
    data["correct_answers"]["{answer_name}"] = total_tut_s
'''


def expected_files(spec: dict[str, Any]) -> dict[str, str]:
    return {
        "info.json": render_info(spec),
        "question.html": render_html(spec),
        "server.py": render_server(spec),
    }


def write_files(files: dict[str, str]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (OUTPUT_DIR / name).write_text(content, encoding="utf-8", newline="\n")


def check_files(files: dict[str, str]) -> list[str]:
    mismatches: list[str] = []
    for name, content in files.items():
        path = OUTPUT_DIR / name
        if not path.is_file() or path.read_text(encoding="utf-8") != content:
            mismatches.append(name)
    return mismatches


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="materialize the staged package")
    mode.add_argument("--check", action="store_true", help="fail if materialized files drifted")
    args = parser.parse_args()

    files = expected_files(load_spec())
    if args.write:
        write_files(files)
        print(f"WROTE {len(files)} files to {OUTPUT_DIR}")
        return 0
    mismatches = check_files(files)
    if mismatches:
        print("DRIFT: " + ", ".join(mismatches))
        return 1
    print("PASS: generated package exactly matches source_spec.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
