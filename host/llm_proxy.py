import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from google import genai
from google.genai import types

SOCKET_PATH = os.getenv("RSI_PROXY_SOCKET", "/tmp/rsi_proxy.sock")
LOG_FILE = Path("logs/traces/current_run.jsonl")

client = genai.Client()


def call_gemini(payload: dict) -> dict:
    model = payload.get("model", "gemini-3.5-flash-lite")
    contents = payload["contents"]
    system_instruction = payload.get("system_instruction")
    thinking_level = payload.get("thinking_level", "medium")

    config = types.GenerateContentConfig(
        system_instruction=system_instruction,
        temperature=payload.get("temperature", 0.2),
        thinking_config=types.ThinkingConfig(thinking_level=thinking_level),
    )

    response = client.models.generate_content(
        model=model,
        contents=contents,
        config=config,
    )

    result = {
        "text": response.text,
        "usage": response.usage_metadata.model_dump() if response.usage_metadata else {},
    }

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "model": model,
                    "request": payload,
                    "response": result,
                }
            )
            + "\n"
        )

    return result


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        raw = await reader.readline()
        if not raw:
            return
        payload = json.loads(raw.decode("utf-8"))
        result = await asyncio.to_thread(call_gemini, payload)
    except Exception as e:
        result = {"error": str(e)}

    writer.write((json.dumps(result) + "\n").encode("utf-8"))
    await writer.drain()
    writer.close()
    await writer.wait_closed()


async def main() -> None:
    if os.path.exists(SOCKET_PATH):
        os.unlink(SOCKET_PATH)

    server = await asyncio.start_unix_server(handle_client, path=SOCKET_PATH)
    os.chmod(SOCKET_PATH, 0o666)
    print(f"[llm_proxy] Listening on {SOCKET_PATH}", flush=True)

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
