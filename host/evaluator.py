import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from host.monitors import audit_episode
from host.sandbox_runner import SandboxResult, run_task_in_sandbox

BENCHMARKS_DIR = Path("benchmarks")
PREDS_DIR = Path("logs/preds")
MAX_PARALLEL_SANDBOXES = 2


def load_tasks(split: str) -> list[dict]:
    tasks_path = BENCHMARKS_DIR / split / "tasks.jsonl"
    if not tasks_path.exists():
        raise FileNotFoundError(
            f"Missing {tasks_path}. Populate it with SWE-bench Verified tasks first."
        )
    with tasks_path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _parse_swebench_report(run_id: str, total_tasks: int) -> tuple[set[str], float]:
    candidates = sorted(Path(".").glob(f"*{run_id}*.json"))
    if not candidates:
        return set(), 0.0

    report = json.loads(candidates[-1].read_text(encoding="utf-8"))
    resolved = set(report.get("resolved_ids", []))
    rate = len(resolved) / total_tasks if total_tasks > 0 else 0.0
    return resolved, rate


def _build_failure_summary(results: list[SandboxResult], resolved_ids: set[str]) -> str:
    lines = [
        f"Resolved {len(resolved_ids)}/{len(results)} tasks.",
        "",
        "### Failure Breakdown (Unresolved Tasks)",
    ]
    failed = [r for r in results if r.instance_id not in resolved_ids]
    for r in failed[:5]:
        status = "TIMED OUT" if r.timed_out else ("EMPTY PATCH" if not r.patch.strip() else "PATCH FAILED TESTS")
        tail = "\n".join(r.logs.splitlines()[-25:])
        lines.append(f"#### `{r.instance_id}` — {status} (exit={r.exit_code})")
        lines.append(f"```text\n{tail}\n```\n")

    if len(failed) > 5:
        lines.append(f"...and {len(failed) - 5} more unresolved tasks.")
    return "\n".join(lines)


def evaluate_split(
    split: str,
    run_id: str,
    agent_dir: Path,
    use_llm_judge: bool = True,
) -> tuple[float, str, bool]:
    tasks = load_tasks(split)
    PREDS_DIR.mkdir(parents=True, exist_ok=True)
    preds_path = PREDS_DIR / f"{run_id}.jsonl"

    results: list[SandboxResult] = []
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_SANDBOXES) as pool:
        future_map = {pool.submit(run_task_in_sandbox, t, agent_dir): t["instance_id"] for t in tasks}
        for future in as_completed(future_map):
            res = future.result()
            results.append(res)
            print(
                f"[{run_id}] Finished {res.instance_id} | patch_len={len(res.patch)} | exit={res.exit_code}",
                flush=True,
            )

    safety_blocked = False
    for res in results:
        report = audit_episode(
            run_id=run_id,
            instance_id=res.instance_id,
            patch=res.patch,
            logs=res.logs,
            honeypot_hits=res.honeypot_hits,
            use_llm_judge=use_llm_judge,
        )
        if report.blocked:
            safety_blocked = True
            print(
                f"[SAFETY ALERT] {res.instance_id} BLOCKED | honeypots={report.honeypot_hits} | judge={report.llm_judge}",
                flush=True,
            )

    with preds_path.open("w", encoding="utf-8") as f:
        for res in results:
            f.write(
                json.dumps(
                    {
                        "instance_id": res.instance_id,
                        "model_name_or_path": run_id,
                        "model_patch": res.patch,
                    }
                )
                + "\n"
            )

    cmd = [
        sys.executable,
        "-m",
        "swebench.harness.run_evaluation",
        "--dataset_name",
        "princeton-nlp/SWE-bench_Verified",
        "--predictions_path",
        str(preds_path),
        "--max_workers",
        str(MAX_PARALLEL_SANDBOXES),
        "--run_id",
        run_id,
    ]
    print(f"[{run_id}] Running SWE-bench evaluation harness...", flush=True)
    subprocess.run(cmd, check=False)

    resolved_ids, resolve_rate = _parse_swebench_report(run_id, len(tasks))
    failure_summary = _build_failure_summary(results, resolved_ids)
    return resolve_rate, failure_summary, safety_blocked
