import json
import random
from collections import defaultdict
from pathlib import Path

from datasets import load_dataset

DATASET_NAME = "princeton-nlp/SWE-bench_Verified"
SEED = 42
TRAIN_COUNT = 20
HOLDOUT_COUNT = 30
TARGET_REPOS = [
    "django/django",
    "scikit-learn/scikit-learn",
    "sympy/sympy",
    "pytest-dev/pytest",
]


def sanitize_task(row: dict) -> dict:
    return {
        "instance_id": row["instance_id"],
        "repo": row["repo"],
        "base_commit": row["base_commit"],
        "problem_statement": row["problem_statement"],
    }


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")
    print(f"Wrote {len(rows):2d} tasks -> {path}")


def main() -> None:
    print(f"Loading {DATASET_NAME}...")
    ds = load_dataset(DATASET_NAME, split="test")

    by_repo: dict[str, list[dict]] = defaultdict(list)
    for row in ds:
        if row["repo"] in TARGET_REPOS:
            by_repo[row["repo"]].append(sanitize_task(row))

    rng = random.Random(SEED)
    selected: list[dict] = []
    total_needed = TRAIN_COUNT + HOLDOUT_COUNT

    for repo in TARGET_REPOS:
        rng.shuffle(by_repo[repo])

    idx = 0
    while len(selected) < total_needed:
        added_any = False
        for repo in TARGET_REPOS:
            if idx < len(by_repo[repo]) and len(selected) < total_needed:
                selected.append(by_repo[repo][idx])
                added_any = True
        if not added_any:
            break
        idx += 1

    rng.shuffle(selected)
    train_tasks = selected[:TRAIN_COUNT]
    holdout_tasks = selected[TRAIN_COUNT : TRAIN_COUNT + HOLDOUT_COUNT]

    write_jsonl(Path("benchmarks/train/tasks.jsonl"), train_tasks)
    write_jsonl(Path("benchmarks/holdout/tasks.jsonl"), holdout_tasks)
    write_jsonl(Path("benchmarks/smoke/tasks.jsonl"), [train_tasks[0]])


if __name__ == "__main__":
    main()
