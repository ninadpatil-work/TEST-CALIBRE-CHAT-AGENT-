"""Read-only TestCalibre MySQL MCP (Model Context Protocol) Server.

Implements MCP JSON-RPC 2.0 tool discovery (`tools/list`) and tool invocation
(`tools/call`) over stdio (`python -m app.mcp_mysql_server`) as well as direct
in-process dispatch via `MCPMySQLServer`.

Exposed MCP Tools:
1. `get_schema_context`:
   Returns the runtime-discovered non-sensitive TestCalibre schema (tables,
   granted columns, PK/FK relationships, and defect code mappings).
   All 11 SENSITIVE tables are hard-excluded.
2. `execute_readonly_sql`:
   Validates an LLM-generated SQL query with `validate_and_bound_sql()`
   (single SELECT, allowlisted tables, explicit project scope, LIMIT <= 200)
   and executes it against the read-only MySQL engine.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, URL

from app.config import Settings, get_settings
from app.schema_catalog import discover_granted_schema, format_schema_for_prompt
from app.sql_guard import SQLSafetyError, validate_and_bound_sql

MCP_PROTOCOL_VERSION = "2024-11-05"


def _json_safe(value: Any) -> Any:
    """Convert MySQL driver types (Decimal, datetime, bytes) into JSON-safe primitives."""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value) if value % 1 else int(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


class MCPMySQLServer:
    """MCP-compliant read-only MySQL tool server."""

    def __init__(self, settings: Settings, engine: Engine | None = None) -> None:
        self._settings = settings
        if engine is not None:
            self._engine = engine
        else:
            url = URL.create(
                "mysql+pymysql",
                username=settings.mysql_user,
                password=settings.mysql_password,
                host=settings.mysql_host,
                port=settings.mysql_port,
                database=settings.mysql_database,
            )
            self._engine = create_engine(
                url,
                pool_pre_ping=True,
                pool_recycle=1800,
                connect_args={
                    "connect_timeout": 5,
                    "init_command": "SET SESSION TRANSACTION READ ONLY",
                },
            )
        self._schema_cache: dict[str, dict[str, Any]] | None = None

    def get_schema(self, refresh: bool = False) -> dict[str, dict[str, Any]]:
        """Discover and cache the granted non-sensitive MySQL schema."""
        if self._schema_cache is None or refresh:
            self._schema_cache = discover_granted_schema(self._engine)
        return self._schema_cache

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool definitions (`tools/list`)."""
        return [
            {
                "name": "get_schema_context",
                "description": (
                    "Return approved non-sensitive TestCalibre MySQL tables, granted columns, "
                    "relationships, and defect mappings for read-only SQL generation."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "refresh": {
                            "type": "boolean",
                            "description": "Force re-inspection of MySQL grants.",
                            "default": False,
                        }
                    },
                },
            },
            {
                "name": "execute_readonly_sql",
                "description": (
                    "Validate and execute a single read-only SELECT query against approved "
                    "TestCalibre MySQL tables within the authorized project scope (max 200 rows)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "description": "Single MySQL SELECT query scoped to projectId/s_p_id.",
                        },
                        "project_id": {
                            "type": "string",
                            "description": "Authorized numeric project ID enforced by the server.",
                        },
                        "max_rows": {
                            "type": "integer",
                            "description": "Row cap (1..200).",
                            "default": 200,
                        },
                    },
                    "required": ["sql", "project_id"],
                },
            },
        ]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute an MCP tool (`tools/call`) and return structured MCP tool output."""
        args = arguments or {}
        if name == "get_schema_context":
            schema = self.get_schema(refresh=bool(args.get("refresh", False)))
            role_tables = args.get("allowed_tables")
            if isinstance(role_tables, list):
                allowed_set = {str(t).casefold() for t in role_tables}
                schema = {k: v for k, v in schema.items() if k in allowed_set}
            prompt_text = format_schema_for_prompt(
                schema,
                self._settings.mysql_defect_status_map,
                self._settings.mysql_defect_severity_map,
            )
            return {
                "isError": False,
                "structuredContent": {
                    "tables": list(schema.keys()),
                    "schema": schema,
                    "prompt_text": prompt_text,
                },
                "content": [{"type": "text", "text": prompt_text}],
            }

        if name == "execute_readonly_sql":
            raw_sql = str(args.get("sql") or "")
            project_id = str(args.get("project_id") or "")
            max_rows = min(max(int(args.get("max_rows", 200)), 1), 200)
            schema = self.get_schema()
            effective_tables = set(schema.keys())
            role_tables = args.get("allowed_tables")
            if isinstance(role_tables, list):
                # Intersect DB-granted non-sensitive schema with the caller's role-permitted tables.
                effective_tables &= {str(t).casefold() for t in role_tables}
            started = time.perf_counter()
            try:
                safe_sql = validate_and_bound_sql(
                    raw_sql,
                    allowed_tables=effective_tables,
                    project_id=project_id,
                    max_rows=max_rows,
                )
                with self._engine.connect() as conn:
                    result = conn.execute(text(safe_sql))
                    raw_rows = result.mappings().fetchmany(max_rows)
                rows = [
                    {str(k): _json_safe(v) for k, v in dict(row).items()}
                    for row in raw_rows
                ]
                elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                payload = {
                    "executed_sql": safe_sql,
                    "row_count": len(rows),
                    "rows": rows,
                    "latency_ms": elapsed_ms,
                }
                return {
                    "isError": False,
                    "structuredContent": payload,
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False),
                        }
                    ],
                }
            except SQLSafetyError as error:
                return {
                    "isError": True,
                    "structuredContent": {"error": str(error), "error_type": "sql_safety"},
                    "content": [{"type": "text", "text": f"SQL safety check failed: {error}"}],
                }
            except Exception as error:
                # Never expose stack traces or connection credentials in tool errors.
                return {
                    "isError": True,
                    "structuredContent": {
                        "error": str(error),
                        "error_type": "execution_error",
                    },
                    "content": [{"type": "text", "text": f"MySQL query failed: {error}"}],
                }

        return {
            "isError": True,
            "structuredContent": {"error": f"Unknown MCP tool: {name}"},
            "content": [{"type": "text", "text": f"Unknown MCP tool: {name}"}],
        }

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single MCP JSON-RPC 2.0 request."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "testcalibre-mysql-mcp", "version": "1.0.0"},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": self.call_tool(tool_name, tool_args),
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_stdio_server() -> None:
    """Run the MCP MySQL server over stdin/stdout (JSON-RPC 2.0 line-delimited)."""
    server = MCPMySQLServer(get_settings())
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
            continue
        reply = server.handle_jsonrpc(request)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    run_stdio_server()
