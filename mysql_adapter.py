from __future__ import annotations

import re
from typing import Any, Mapping


class ReadOnlyMySQLQueryRunner:
    """Parameterized SELECT runner for approved, fixed query templates.

    This is intentionally not connected to the demo repository: table names, joins,
    status mappings, keys and credentials must come from Test Calibre engineering.
    Query strings must be application-owned configuration; never pass chat text here.
    """

    _ALLOWED_PARAMETERS = {
        "project_id", "release_id", "severity", "status", "assignee",
        "age_days", "suite_id", "iteration", "limit", "offset",
    }

    def __init__(self, dsn: str, templates: Mapping[str, str]) -> None:
        if not dsn:
            raise ValueError("MYSQL_DSN has not been configured.")
        if not templates:
            raise ValueError("Approved SQL query templates have not been configured.")
        from sqlalchemy import create_engine

        self._templates = dict(templates)
        self._engine = create_engine(
            dsn,
            pool_pre_ping=True,
            connect_args={"init_command": "SET SESSION TRANSACTION READ ONLY"},
        )

    def execute(self, query_name: str, parameters: Mapping[str, Any], max_rows: int = 200) -> list[dict[str, Any]]:
        from sqlalchemy import text

        sql = self._templates.get(query_name)
        if not sql:
            raise KeyError(f"No approved query template configured for {query_name!r}.")
        self._validate_select(sql, parameters)
        bounded = dict(parameters)
        if "limit" in bounded:
            bounded["limit"] = min(max(int(bounded["limit"]), 1), max_rows)
        with self._engine.connect() as connection:
            result = connection.execute(text(sql), bounded)
            rows = result.mappings().fetchmany(max_rows + 1)
            if len(rows) > max_rows:
                raise ValueError("The query exceeded the result cap; configure bounded pagination.")
            return [dict(row) for row in rows]

    @classmethod
    def _validate_select(cls, sql: str, parameters: Mapping[str, Any]) -> None:
        normalized = sql.strip()
        if not re.match(r"(?is)^select\b", normalized):
            raise ValueError("Only a single SELECT statement is allowed.")
        if any(token in normalized for token in (";", "--", "/*", "*/")):
            raise ValueError("SQL comments and statement separators are not allowed in query templates.")
        if re.search(r"(?is)\b(into|for\s+update|lock\s+in\s+share\s+mode|sleep|benchmark)\b", normalized):
            raise ValueError("The configured query contains a blocked SQL construct.")
        named_parameters = set(re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", normalized))
        if not named_parameters:
            raise ValueError("Approved query templates must use named parameters.")
        if not named_parameters.issubset(cls._ALLOWED_PARAMETERS):
            raise ValueError("The query uses an unsupported parameter name.")
        if named_parameters != set(parameters):
            raise ValueError("Query parameters do not match the configured placeholders.")
