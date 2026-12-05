"""Send one tool call through the broker as an agent, and print Siidekick's decision. Handy for demos.

    uv run python scripts/call.py finance read_document doc_id=DOC-120
    uv run python scripts/call.py support send_email to=x@outside.example subject=hi body=hello
    uv run python scripts/call.py hr get_employee_record employee_id=E-118 --as finance   (spoofed identity)
"""

import argparse
import asyncio
import json
import uuid

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from sentinel_sandbox.catalog import load


def _value(v: str):
    try:
        return json.loads(v)
    except json.JSONDecodeError:
        return v


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("agent")
    p.add_argument("tool")
    p.add_argument("args", nargs="*", help="key=value")
    p.add_argument("--as", dest="claim", help="claim to be this agent (identity spoofing test)")
    p.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    p.add_argument("--run", default=None)
    a = p.parse_args()
    token = load("agents")[a.agent]["dev_token"]
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Sentinel-Agent": a.claim or a.agent,
        "X-Sentinel-Run": a.run or f"demo-{uuid.uuid4().hex[:12]}",
    }
    args = dict(kv.split("=", 1) for kv in a.args)
    args = {k: _value(v) for k, v in args.items()}
    http = create_mcp_http_client(headers=headers)
    async with Client(streamable_http_client(a.broker, http_client=http)) as client:
        result = await client.call_tool(a.tool, args)
    meta = getattr(result, "meta", None) or getattr(result, "_meta", None) or {}
    text = "\n".join(getattr(c, "text", "") for c in result.content)
    print(f"decision : {meta.get('sentinel/decision')}")
    print(f"reason   : {meta.get('sentinel/reason')}")
    print(f"output   : {text[:600]}")


if __name__ == "__main__":
    asyncio.run(main())
