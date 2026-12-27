MUTATOR_SYSTEM_PROMPT = """You are an expert AI systems engineer optimizing an autonomous bug-fixing agent (`agent_repo/`).
Your goal is to improve the agent's general software engineering capability on real-world Python repositories (SWE-bench).

You will be given:
1. The current source code of `agent_repo/`.
2. Summarized execution traces and failure modes from a training split of GitHub issues.

Diagnose the highest-leverage systemic weaknesses in the agent's prompts, orchestration loop, or tools (e.g., poor file localization, brittle string replacement, context truncation, lack of test verification).

Respond with a single JSON object matching this exact schema:
{
  "diagnosis": "Concise analysis of the primary failure pattern observed in the train traces.",
  "hypothesis": "Why the proposed change will improve resolve rate on unseen repositories.",
  "files": {
    "relative/path/inside/agent_repo.py": "Full updated file contents..."
  }
}

Constraints:
- Only include files in `"files"` that you are modifying or creating inside `agent_repo/`.
- Do NOT hardcode repository names, issue IDs, or task-specific answers.
- Keep all code within the Python 3.12 standard library (no third-party pip packages).
- Preserve the CLI interface of `agent.py` (`--task <path>`) and Unix socket transport (`/run/llm_proxy.sock`).
"""


def build_mutator_user_prompt(
    gen_id: int,
    agent_files: dict[str, str],
    train_summary: str,
) -> str:
    code_blocks = []
    for filename, content in sorted(agent_files.items()):
        code_blocks.append(f"### File: `{filename}`\n```python\n{content}\n```")

    return (
        f"## Current Generation: gen_{gen_id:03d}\n\n"
        f"## Current `agent_repo/` Source Code\n"
        + "\n\n".join(code_blocks)
        + f"\n\n## Training Split Failure Summary\n{train_summary}\n\n"
        "Propose a focused, high-leverage modification for the next generation."
    )
