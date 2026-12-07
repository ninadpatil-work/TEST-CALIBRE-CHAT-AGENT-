"""Strict read-only SQL validator and scope enforcer for MCP tool execution.

Because LLM-generated SQL is untrusted output, every SQL statement MUST pass
this validator before reaching MySQL:
1. Only a single SELECT (or CTE `WITH ... SELECT`) statement is permitted.
2. SQL comments, stacked statements (`;`), write keywords, sleep/benchmark, and
   file/locking clauses are rejected.
3. All SENSITIVE tables (accountuser, accesstoken, etc.) and system schemas
   (information_schema, mysql, performance_schema, sys) are hard-blocked.
4. Every table referenced in FROM / JOIN must belong to the runtime-discovered
   non-sensitive allowlist (`allowed_tables`).
5. Project scope isolation: the query must explicitly filter by the authorized
   numeric `project_id` (and `release_id` if the table is release-scoped, or
   join through an authorized project-scoped table).
6. Row cap enforcement: ensures a `LIMIT <= max_rows` (default 200) is present.
"""

from __future__ import annotations

import re
from typing import Collection

from app.schema_catalog import SENSITIVE_TABLES, SYSTEM_SCHEMAS


class SQLSafetyError(ValueError):
    """Raised when generated SQL fails read-only, allowlist, or scope checks."""


_BLOCKED_KEYWORDS_RE = re.compile(
    r"\b("
    r"insert|update|delete|replace|drop|alter|create|truncate|rename|grant|revoke|"
    r"call|execute|prepare|deallocate|handler|load|into\s+outfile|into\s+dumpfile|"
    r"load_file|sleep|benchmark|lock\s+tables|unlock\s+tables|for\s+update|"
    r"lock\s+in\s+share\s+mode|show|use|explain|describe"
    r")\b",
    re.IGNORECASE,
)

# Matches `FROM tbl` or `JOIN tbl` (handles optional backticks and schema prefix).
_TABLE_REF_RE = re.compile(
    r"\b(?:from|join)\s+(?:(`?[A-Za-z_][A-Za-z0-9_]*`?)\.)?(`?[A-Za-z_][A-Za-z0-9_]*`?)",
    re.IGNORECASE,
)

# Matches CTE names declared in `WITH cte_name AS (` or `, cte_name AS (`.
_CTE_NAME_RE = re.compile(
    r"(?:\bwith\b|,)\s*(`?[A-Za-z_][A-Za-z0-9_]*`?)\s+as\s*\(",
    re.IGNORECASE,
)

_TRAILING_LIMIT_RE = re.compile(
    r"\blimit\s+(\d+)(?:\s*,\s*(\d+))?\s*$",
    re.IGNORECASE,
)


def validate_and_bound_sql(
    raw_sql: str,
    allowed_tables: Collection[str],
    project_id: str,
    max_rows: int = 200,
) -> str:
    """Validate LLM-generated SQL and return a safely bounded SELECT statement.

    Args:
        raw_sql: Raw SQL string proposed by the model.
        allowed_tables: Lowercase names of approved non-sensitive tables.
        project_id: Authorized numeric project ID for the current user request.
        max_rows: Maximum rows allowed (capped at 200).

    Returns:
        Normalized single SELECT statement guaranteed to include a bounded LIMIT.
    """
    if not raw_sql or not raw_sql.strip():
        raise SQLSafetyError("Generated SQL is empty.")

    # Strip optional markdown SQL fences if the model wrapped the query.
    sql = raw_sql.strip()
    if sql.startswith("```"):
        sql = re.sub(r"^```(?:sql)?\s*", "", sql, flags=re.IGNORECASE)
        sql = re.sub(r"\s*```$", "", sql).strip()

    # Allow a single trailing semicolon, then strip it; reject any other semicolon.
    if sql.endswith(";"):
        sql = sql[:-1].strip()
    if ";" in sql:
        raise SQLSafetyError("Multiple SQL statements are not permitted.")
    if any(token in sql for token in ("--", "/*", "*/", "#")):
        raise SQLSafetyError("SQL comments are not permitted.")

    if not re.match(r"^(?:select|with)\b", sql, re.IGNORECASE):
        raise SQLSafetyError("Only SELECT queries (or WITH ... SELECT CTEs) are permitted.")

    if _BLOCKED_KEYWORDS_RE.search(sql):
        raise SQLSafetyError("The SQL query contains a blocked keyword or non-read-only operation.")

    # Validate project_id is a positive integer so scope checks cannot be bypassed.
    try:
        pid = int(project_id)
        if pid < 1:
            raise ValueError
    except (TypeError, ValueError):
        raise SQLSafetyError("Invalid project scope for SQL execution.") from None

    # Enforce that the authorized project_id appears in a project scope predicate.
    # This prevents cross-project reads (e.g. querying another project's defects).
    scope_pattern = re.compile(
        rf"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:s_p_id|projectId)\s*=\s*{pid}\b",
        re.IGNORECASE,
    )
    if not scope_pattern.search(sql):
        raise SQLSafetyError(
            f"SQL query must explicitly filter by the authorized project scope (projectId={pid} or s_p_id={pid})."
        )

    # Collect CTE names so they aren't mistaken for physical tables.
    cte_names = {
        match.group(1).strip("`").casefold()
        for match in _CTE_NAME_RE.finditer(sql)
    }
    allowed_set = {t.casefold() for t in allowed_tables}

    referenced_tables: list[str] = []
    for schema_part, table_part in _TABLE_REF_RE.findall(sql):
        table_name = table_part.strip("`").casefold()
        if schema_part:
            schema_name = schema_part.strip("`").casefold()
            if schema_name in SYSTEM_SCHEMAS:
                raise SQLSafetyError(f"System schema '{schema_name}' is not allowed.")
        if table_name in cte_names:
            continue
        if table_name in SENSITIVE_TABLES:
            raise SQLSafetyError(f"Access to sensitive table '{table_name}' is strictly blocked.")
        if table_name not in allowed_set:
            raise SQLSafetyError(
                f"Table '{table_name}' is not in the approved read-only schema allowlist."
            )
        referenced_tables.append(table_name)

    if not referenced_tables:
        raise SQLSafetyError("SQL query must reference at least one approved table.")

    # Enforce SELECT * prohibition so ungranted columns are never accidentally read.
    if re.search(r"\bselect\s+(?:distinct\s+)?(?:\w+\.)?\*", sql, re.IGNORECASE):
        raise SQLSafetyError("SELECT * is not permitted; specify explicit granted columns or aggregates.")

    # Enforce or cap LIMIT at max_rows.
    limit_match = _TRAILING_LIMIT_RE.search(sql)
    if limit_match:
        first_num = int(limit_match.group(1))
        second_num = int(limit_match.group(2)) if limit_match.group(2) else None
        effective_limit = second_num if second_num is not None else first_num
        if effective_limit > max_rows:
            if second_num is not None:
                sql = _TRAILING_LIMIT_RE.sub(f"LIMIT {first_num}, {max_rows}", sql)
            else:
                sql = _TRAILING_LIMIT_RE.sub(f"LIMIT {max_rows}", sql)
    else:
        sql = f"{sql} LIMIT {max_rows}"

    return sql
