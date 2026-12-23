import asyncio
import json
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from app.main import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_http(url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=1.0).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"server did not start: {url}")


@contextmanager
def _live(tmp_path):
    db_path = str(tmp_path / "live.db")
    port = _free_port()
    app = create_app(db_path, public_url=f"http://127.0.0.1:{port}")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_http(f"http://127.0.0.1:{port}/healthz")
    try:
        yield f"http://127.0.0.1:{port}", db_path
    finally:
        server.should_exit = True
        thread.join(timeout=5)


@pytest.fixture
def live_server(tmp_path):
    with _live(tmp_path) as value:
        yield value


async def _session_call(base_url, token, fn, extra_headers=None):
    headers = {"Authorization": f"Bearer {token}", **(extra_headers or {})}
    http_client = create_mcp_http_client(headers=headers)
    async with http_client:
        async with streamable_http_client(base_url + "/mcp", http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await fn(session)


def mcp_call(base_url, token, tool, args, extra_headers=None):
    async def run(session):
        result = await session.call_tool(tool, args)
        text = result.content[0].text if result.content else ""
        try:
            payload = json.loads(text)
        except ValueError:
            payload = text
        return bool(result.is_error), payload

    return asyncio.run(_session_call(base_url, token, run, extra_headers))


def mcp_list_tools(base_url, token, extra_headers=None):
    async def run(session):
        result = await session.list_tools()
        return [tool.name for tool in result.tools]

    return asyncio.run(_session_call(base_url, token, run, extra_headers))
