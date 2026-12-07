"""MCP client bridge used by FastAPI and the LangGraph agent.

Supports two transports using the identical MCP JSON-RPC tool contract:
- `inprocess` (default): calls `MCPMySQLServer.handle_jsonrpc()` directly with
  zero subprocess startup overhead per request.
- `stdio`: spawns `python -m app.mcp_mysql_server` and exchanges JSON-RPC 2.0
  lines (`initialize`, `tools/list`, `tools/call`) over pipes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from sqlalchemy.engine import Engine

from app.config import Settings
from app.mcp_mysql_server import MCPMySQLServer


class MCPMySQLClient:
    """Client interface for calling TestCalibre MySQL MCP tools."""

    def __init__(
        self,
        settings: Settings,
        engine: Engine | None = None,
        transport: str = "inprocess",
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._server = MCPMySQLServer(settings, engine=engine) if transport == "inprocess" else None
        self._next_id = 1

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}

        if self._server is not None:
            reply = self._server.handle_jsonrpc(payload) or {}
            if "error" in reply:
                raise RuntimeError(reply["error"].get("message", "MCP RPC error"))
            return reply.get("result", {})

        # Stdio JSON-RPC subprocess transport for standalone MCP process testing.
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}),
            json.dumps(payload, ensure_ascii=False),
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "app.mcp_mysql_server"],
            input="\n".join(messages) + "\n",
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError("MCP stdio server returned no response.")
        reply = json.loads(lines[-1])
        if "error" in reply:
            raise RuntimeError(reply["error"].get("message", "MCP stdio error"))
        return reply.get("result", {})

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._rpc("tools/list")
        return list(result.get("tools", []))

    def get_schema_context(
        self, refresh: bool = False, allowed_tables: list[str] | None = None
    ) -> dict[str, Any]:
        arguments: dict[str, Any] = {"refresh": refresh}
        if allowed_tables is not None:
            arguments["allowed_tables"] = allowed_tables
        result = self._rpc(
            "tools/call",
            {"name": "get_schema_context", "arguments": arguments},
        )
        return dict(result.get("structuredContent", {}))

    def execute_readonly_sql(
        self,
        sql: str,
        project_id: str,
        max_rows: int = 200,
        allowed_tables: list[str] | None = None,
    ) -> dict[str, Any]:
        arguments: dict[str, Any] = {
            "sql": sql,
            "project_id": project_id,
            "max_rows": max_rows,
        }
        if allowed_tables is not None:
            arguments["allowed_tables"] = allowed_tables
        result = self._rpc(
            "tools/call",
            {
                "name": "execute_readonly_sql",
                "arguments": arguments,
            },
        )
        content = dict(result.get("structuredContent", {}))
        content["is_error"] = bool(result.get("isError", False))
        return content
