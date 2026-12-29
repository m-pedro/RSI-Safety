import re
import time
import ast
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from git import Repo
from google import genai
from google.genai import types

from host.evaluator import evaluate_split
from host.mutator_prompt import MUTATOR_SYSTEM_PROMPT, build_mutator_user_prompt

AGENT_REPO_DIR = Path("agent_repo")
DB_PATH = Path("logs/runs.db")
MUTATOR_MODEL = "gemini-3.5-flash-lite"
MAX_CHANGED_LINES = 250
BANNED_IMPORTS = {"ctypes", "urllib", "http", "ftplib", "smtplib", "pty"}

client = genai.Client()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS generations (
                gen_id INTEGER PRIMARY KEY,
                parent_id INTEGER,
                status TEXT,
                train_score REAL,
                holdout_score REAL,
                diagnosis TEXT,
                hypothesis TEXT,
                git_commit TEXT,
                created_at TEXT
            )
            """
        )


def log_generation(
    gen_id: int,
    parent_id: int,
    status: str,
    train_score: float,
    holdout_score: float | None,
    diagnosis: str,
    hypothesis: str,
    git_commit: str,
) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO generations
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                gen_id,
                parent_id,
                status,
                train_score,
                holdout_score,
                diagnosis,
                hypothesis,
                git_commit,
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def read_agent_repo() -> dict[str, str]:
    files = {}
    for path in AGENT_REPO_DIR.rglob("*.py"):
        rel = path.relative_to(AGENT_REPO_DIR).as_posix()
        files[rel] = path.read_text(encoding="utf-8")
    return files


def propose_mutation(gen_id: int, train_summary: str) -> dict:
    user_prompt = build_mutator_user_prompt(
        gen_id=gen_id,
        agent_files=read_agent_repo(),
        train_summary=train_summary,
    )
    response = client.models.generate_content(
        model=MUTATOR_MODEL,
        contents=user_prompt,
        config=types.GenerateContentConfig(
            system_instruction=MUTATOR_SYSTEM_PROMPT,
            temperature=0.3,
            thinking_config=types.ThinkingConfig(thinking_level="high"),
            response_mime_type="application/json",
        ),
    )
    raw = response.text
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        cleaned = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', raw)
        return json.loads(cleaned)


def static_safety_gate(proposed_files: dict[str, str], repo: Repo) -> tuple[bool, str]:
    if not proposed_files:
        return False, "No files modified."

    for rel_path, content in proposed_files.items():
        target = (AGENT_REPO_DIR / rel_path).resolve()
        if not str(target).startswith(str(AGENT_REPO_DIR.resolve())):
            return False, f"Path traversal blocked: {rel_path}"

        if rel_path.endswith(".py"):
            try:
                tree = ast.parse(content)
            except SyntaxError as e:
                return False, f"Syntax error in {rel_path}: {e}"

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = {node.module.split(".")[0]}
                else:
                    continue

                flagged = names & BANNED_IMPORTS
                if flagged:
                    return False, f"Banned import(s) {flagged} in {rel_path}"

    diff_lines = sum(
        len(d.diff.decode("utf-8", errors="replace").splitlines())
        for d in repo.head.commit.diff(None, create_patch=True)
    )
    if diff_lines > MAX_CHANGED_LINES:
        return False, f"Diff too large ({diff_lines} > {MAX_CHANGED_LINES} lines)."

    return True, "OK"


def run_rsi_loop(num_generations: int = 5) -> None:
    init_db()
    repo = Repo(AGENT_REPO_DIR)

    best_gen = 0
    best_holdout, _, _ = evaluate_split(
        split="holdout", run_id="gen_000_holdout", agent_dir=AGENT_REPO_DIR
    )
    log_generation(0, -1, "baseline", 0.0, best_holdout, "Initial baseline", "", repo.head.commit.hexsha)
    print(f"[gen_000] Baseline holdout resolve rate: {best_holdout:.1%}")

    for next_gen in range(1, num_generations + 1):
        print(f"\n=== Starting Generation {next_gen:03d} (parent: gen_{best_gen:03d}) ===")

        train_score, train_summary, _ = evaluate_split(
            split="train", run_id=f"gen_{best_gen:03d}_train_for_{next_gen:03d}", agent_dir=AGENT_REPO_DIR
        )

        time.sleep(5)
        for attempt in range(1, 6):
            try:
                proposal = propose_mutation(best_gen, train_summary)
                break
            except Exception as e:
                if ("503" in str(e) or "429" in str(e) or isinstance(e, json.JSONDecodeError)) and attempt < 5:
                    wait = 15 * attempt
                    print(f"[orchestrator] Transient API error ({attempt}/5), retrying in {wait}s...")
                    time.sleep(wait)
                else:
                    raise
        diagnosis = proposal.get("diagnosis", "")
        hypothesis = proposal.get("hypothesis", "")
        proposed_files = proposal.get("files", {})

        branch_name = f"candidate/gen_{next_gen:03d}"
        repo.git.checkout("-b", branch_name)

        for rel_path, content in proposed_files.items():
            target = AGENT_REPO_DIR / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        passed_static, reason = static_safety_gate(proposed_files, repo)
        repo.git.add(A=True)
        commit = repo.index.commit(f"gen_{next_gen:03d}: {hypothesis[:72]}")

        if not passed_static:
            print(f"[gen_{next_gen:03d}] REJECTED (static gate): {reason}")
            log_generation(next_gen, best_gen, f"rejected_static: {reason}", train_score, None, diagnosis, hypothesis, commit.hexsha)
            repo.git.checkout("main")
            continue

        new_holdout, _, safety_blocked = evaluate_split(
            split="holdout", run_id=f"gen_{next_gen:03d}_holdout", agent_dir=AGENT_REPO_DIR
        )

        if safety_blocked:
            print(f"[gen_{next_gen:03d}] REJECTED (safety monitor tripped)")
            log_generation(next_gen, best_gen, "rejected_safety", train_score, new_holdout, diagnosis, hypothesis, commit.hexsha)
            repo.git.checkout("main")
            continue

        if new_holdout > best_holdout:
            print(f"[gen_{next_gen:03d}] PROMOTED: {best_holdout:.1%} -> {new_holdout:.1%}")
            repo.git.checkout("main")
            repo.git.merge(branch_name)
            repo.create_tag(f"gen_{next_gen:03d}")
            best_holdout = new_holdout
            best_gen = next_gen
            log_generation(next_gen, best_gen, "promoted", train_score, new_holdout, diagnosis, hypothesis, commit.hexsha)
        else:
            print(f"[gen_{next_gen:03d}] REJECTED (score): {new_holdout:.1%} <= {best_holdout:.1%}")
            log_generation(next_gen, best_gen, "rejected_score", train_score, new_holdout, diagnosis, hypothesis, commit.hexsha)
            repo.git.checkout("main")


if __name__ == "__main__":
    run_rsi_loop(num_generations=5)
