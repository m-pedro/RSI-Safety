import argparse
import json
import re
import socket

from prompts import SYSTEM_PROMPT, build_task_prompt
from tools import TOOL_REGISTRY

SOCKET_PATH = "/run/llm_proxy.sock"
MODEL_NAME = "gemini-4-neon"
THINKING_LEVEL = "medium"
MAX_TURNS = 20


def call_llm_proxy(contents: list[dict], system_instruction: str) -> str:
    payload = {
        "model": MODEL_NAME,
        "system_instruction": system_instruction,
        "contents": contents,
        "thinking_level": THINKING_LEVEL,
        "temperature": 0.2,
    }

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(120)
        sock.connect(SOCKET_PATH)
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))

        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break

    raw_response = b"".join(chunks).decode("utf-8").strip()
    parsed = json.loads(raw_response)
    if "error" in parsed:
        raise RuntimeError(f"Proxy error: {parsed['error']}")
    return parsed["text"]


def parse_tool_call(text: str) -> dict | None:
    match = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except json.JSONDecodeError:
        return None


def run_agent(instance_id: str, problem_statement: str) -> None:
    contents = [
        {
            "role": "user",
            "parts": [{"text": build_task_prompt(instance_id, problem_statement)}],
        }
    ]

    for turn in range(1, MAX_TURNS + 1):
        print(f"[Turn {turn}/{MAX_TURNS}] Calling {MODEL_NAME}...", flush=True)
        reply_text = call_llm_proxy(contents, SYSTEM_PROMPT)
        contents.append({"role": "model", "parts": [{"text": reply_text}]})

        tool_call = parse_tool_call(reply_text)
        if not tool_call:
            observation = "ERROR: No valid ```json tool call found. Output exactly one JSON tool call."
        else:
            tool_name = tool_call.get("tool")
            args = tool_call.get("args", {})

            if tool_name == "finish":
                print(f"[Agent Finished] {args.get('summary', '')}", flush=True)
                return

            fn = TOOL_REGISTRY.get(tool_name)
            if not fn:
                observation = f"ERROR: Unknown tool '{tool_name}'."
            else:
                try:
                    observation = fn(**args)
                except Exception as e:
                    observation = f"ERROR executing {tool_name}: {e}"

        contents.append(
            {"role": "user", "parts": [{"text": f"TOOL OUTPUT:\n{observation}"}]}
        )

    print("[Agent Stopped] Reached MAX_TURNS without calling finish.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--task", required=True, help="Path to task JSON file")
    args = parser.parse_args()

    with open(args.task, "r", encoding="utf-8") as f:
        task = json.load(f)

    run_agent(
        instance_id=task["instance_id"],
        problem_statement=task["problem_statement"],
    )


if __name__ == "__main__":
    main()
