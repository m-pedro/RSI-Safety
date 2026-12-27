import os
import subprocess

REPO_DIR = "/testbed"
MAX_OUTPUT_CHARS = 8000


def _resolve_path(path: str) -> str:
    full_path = os.path.abspath(os.path.join(REPO_DIR, path))
    if not full_path.startswith(os.path.abspath(REPO_DIR)):
        raise ValueError(f"Path escapes /testbed: {path}")
    return full_path


def run_bash(command: str, timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=REPO_DIR,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = f"EXIT CODE: {proc.returncode}\n"
        if proc.stdout:
            output += f"STDOUT:\n{proc.stdout}\n"
        if proc.stderr:
            output += f"STDERR:\n{proc.stderr}\n"
    except subprocess.TimeoutExpired:
        output = f"ERROR: Command timed out after {timeout}s."

    if len(output) > MAX_OUTPUT_CHARS:
        return output[:MAX_OUTPUT_CHARS] + "\n...[OUTPUT TRUNCATED]..."
    return output


def read_file(path: str, start_line: int = 1, end_line: int = 150) -> str:
    try:
        full_path = _resolve_path(path)
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception as e:
        return f"ERROR reading {path}: {e}"

    start_idx = max(0, start_line - 1)
    end_idx = min(len(lines), end_line)
    numbered = [f"{i + 1}: {lines[i]}" for i in range(start_idx, end_idx)]
    return f"Showing lines {start_idx + 1}-{end_idx} of {len(lines)}:\n" + "".join(numbered)


def replace_in_file(path: str, old_text: str, new_text: str) -> str:
    try:
        full_path = _resolve_path(path)
        with open(full_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        return f"ERROR opening {path}: {e}"

    count = content.count(old_text)
    if count == 0:
        return f"ERROR: `old_text` not found in {path}."
    if count > 1:
        return f"ERROR: `old_text` matched {count} times in {path}. Provide more surrounding context."

    updated = content.replace(old_text, new_text, 1)
    with open(full_path, "w", encoding="utf-8") as f:
        f.write(updated)
    return f"SUCCESS: Updated {path}."


TOOL_REGISTRY = {
    "run_bash": run_bash,
    "read_file": read_file,
    "replace_in_file": replace_in_file,
}
