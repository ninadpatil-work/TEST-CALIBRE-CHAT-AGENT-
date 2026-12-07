"""TestCalibre MySQL schema catalog and runtime grant discovery.

This module combines two sources of truth:
1. Static, LLM-safe table metadata & foreign-key relationships from the
   TestCalibre Database Overview (explicitly excluding all SENSITIVE tables).
2. Live column privileges granted to the configured MySQL read-only user
   (discovered via SHOW COLUMNS / SHOW GRANTS on approved non-sensitive tables).

Why both?
- The LLM needs business descriptions and join keys (e.g. s_defect.projectId ->
  s_project.s_p_id) to write accurate SQL.
- The read-only DB user (`tc_copilot_ro`) only has SELECT on a subset of
  tables/columns. Advertising only granted columns prevents the LLM from
  generating SQL that fails with MySQL Error 1142 (SELECT command denied).
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

# ---------------------------------------------------------------------------
# Hard-blocked tables (11 SENSITIVE tables + system schemas).
# These tables contain credentials, password hashes, tokens, API keys, PII,
# or immutable audit trails and MUST NEVER be exposed to the LLM or NL-to-SQL.
# ---------------------------------------------------------------------------
SENSITIVE_TABLES: frozenset[str] = frozenset(
    {
        "accountuser",
        "accesstoken",
        "s_refresh_tokens",
        "s_employees",
        "s_jiraconfig",
        "s_jiratoken",
        "s_emailsetting",
        "s_projemailsetting",
        "s_agentconfig",
        "s_license",
        "s_auditlogs",
    }
)

SYSTEM_SCHEMAS: frozenset[str] = frozenset(
    {"information_schema", "mysql", "performance_schema", "sys"}
)

# ---------------------------------------------------------------------------
# Non-sensitive domain table descriptions & key relationships for LLM context.
# When a table is granted to the MySQL read-only user, its description and join
# hints here are included in the prompt passed to the NL-to-SQL step.
# ---------------------------------------------------------------------------
TABLE_METADATA: dict[str, dict[str, Any]] = {
    "s_project": {
        "category": "Project & Release Management",
        "description": "Core project metadata, code, status, and RAG health.",
        "pk": "s_p_id",
        "project_col": "s_p_id",
        "account_col": "accountId",
        "relationships": [],
    },
    "s_release": {
        "category": "Project & Release Management",
        "description": "Release cycles under a project (match release by s_r_id, NOT s_r_releaseId).",
        "pk": "s_r_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": ["s_release.projectId -> s_project.s_p_id"],
    },
    "s_project_kpi": {
        "category": "Project & Release Management",
        "description": "Pre-aggregated open critical defect and pending execution counts per project.",
        "pk": "id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": ["s_project_kpi.projectId -> s_project.s_p_id"],
    },
    "s_release_kpi": {
        "category": "Project & Release Management",
        "description": "Pre-aggregated release readiness KPIs, test counts, defect counts, and RAG health.",
        "pk": "id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": ["s_release_kpi.s_r_id -> s_release.s_r_id"],
    },
    "s_project_activity": {
        "category": "Project & Release Management",
        "description": "Test Plans linking a project, release, and QA activity with schedule and completion %.",
        "pk": "s_pa_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [
            "s_project_activity.projectId -> s_project.s_p_id",
            "s_project_activity.releaseId -> s_release.s_r_id",
        ],
    },
    "s_riskissue": {
        "category": "Project & Release Management",
        "description": "Risks and issues logged against projects, releases, and test plans.",
        "pk": "s_r_id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": ["s_riskissue.s_r_activityId -> s_project_activity.s_pa_id"],
    },
    "s_rtm": {
        "category": "Requirements & Traceability (RTM)",
        "description": "Requirements Traceability Matrix user stories/requirements with coverage and approval status.",
        "pk": "s_rtm_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [
            "s_rtm.projectId -> s_project.s_p_id",
            "s_rtm.releaseId -> s_release.s_r_id",
        ],
    },
    "s_testcase": {
        "category": "Test Case Management",
        "description": "Master test case records (test case number, name, execution category).",
        "pk": "s_t_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [
            "s_testcase.projectId -> s_project.s_p_id",
            "s_testcase.releaseId -> s_release.s_r_id",
        ],
    },
    "s_testsuite": {
        "category": "Test Execution",
        "description": "Test suites grouping test cases for execution within a project and release.",
        "pk": "s_ts_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [
            "s_testsuite.projectId -> s_project.s_p_id",
            "s_testsuite.releaseId -> s_release.s_r_id",
        ],
    },
    "s_testexecution": {
        "category": "Test Execution",
        "description": "Master test-case execution state inside a test suite (Pass/Fail/Block, executionat).",
        "pk": "s_st_id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": [
            "s_testexecution.testcaseId -> s_testcase.s_t_id",
            "s_testexecution.testsuiteId -> s_testsuite.s_ts_id",
        ],
    },
    "s_testcaserun": {
        "category": "Test Execution",
        "description": "Iteration-level execution history snapshots per test execution.",
        "pk": "s_st_id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": [
            "s_testcaserun.testexecutionId -> s_testexecution.s_st_id",
            "s_testcaserun.testsuiteId -> s_testsuite.s_ts_id",
        ],
    },
    "s_defect": {
        "category": "Defect Management",
        "description": "Core defect/bug records (defect number, severity code, status code, priority).",
        "pk": "s_d_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [
            "s_defect.projectId -> s_project.s_p_id",
            "s_defect.releaseId -> s_release.s_r_id",
        ],
    },
    "s_defectstatusmaster": {
        "category": "Defect Management",
        "description": "Defect status master definitions.",
        "pk": "s_ds_id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": ["s_defect.s_d_status -> s_defectstatusmaster.s_ds_id"],
    },
    "s_severity": {
        "category": "Organization & Master Configuration",
        "description": "Defect severity master with SLA turnaround time and critical KPI flag.",
        "pk": "s_c_id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": ["s_defect.s_d_severity -> s_severity.s_c_id"],
    },
    "severitymaster": {
        "category": "Organization & Master Configuration",
        "description": "Account-level severity numeric code mapping (showstopper, high, medium, low).",
        "pk": "id",
        "project_col": None,
        "account_col": "accountId",
        "relationships": [],
    },
    "s_task": {
        "category": "Task Management",
        "description": "QA task tracking records linked to projects and test plans.",
        "pk": "s_t_id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": ["s_task.projectId -> s_project.s_p_id"],
    },
    "s_dsrtbl": {
        "category": "Analytics & DSR",
        "description": "Daily Status Report (DSR) narrative summaries per project, release, and date.",
        "pk": "id",
        "project_col": "projectId",
        "account_col": "accountId",
        "relationships": [],
    },
}

_GRANT_TABLE_RE = re.compile(
    r"ON\s+(?:`[^`]+`\.)?`([^`]+)`\s+TO\b",
    re.IGNORECASE,
)


def discover_granted_schema(engine: Engine) -> dict[str, dict[str, Any]]:
    """Inspect MySQL grants for the active read-only account, excluding SENSITIVE tables.

    Returns a dictionary keyed by lowercase table name with:
      - ``columns``: list of granted column names
      - ``description``: domain summary (from TABLE_METADATA if available)
      - ``pk`` / ``relationships`` / ``project_col`` / ``account_col``
    """
    granted_tables: dict[str, dict[str, Any]] = {}
    with engine.connect() as conn:
        dialect_name = conn.dialect.name
        if dialect_name == "sqlite":
            # Support SQLite in-memory unit tests seamlessly.
            rows = conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='table'")
            ).fetchall()
            candidate_tables = [str(r[0]) for r in rows]
        else:
            grant_rows = conn.execute(text("SHOW GRANTS")).fetchall()
            found: set[str] = set()
            for (grant_sql,) in grant_rows:
                match = _GRANT_TABLE_RE.search(str(grant_sql))
                if match:
                    found.add(match.group(1))
            candidate_tables = sorted(found)

        for table_name in candidate_tables:
            normalized = table_name.casefold()
            if normalized in SENSITIVE_TABLES:
                # Defense in depth: never expose sensitive tables even if granted.
                continue
            if normalized in {"role", "rolemapping", "acl", "permission", "s_role", "s_role_management", "s_basic_rules", "s_module_mapping", "s_rule_module", "s_project_members", "s_activity_members"}:
                # RBAC/auth tables are used only by backend authorization, not NL-to-SQL.
                continue
            try:
                if dialect_name == "sqlite":
                    col_rows = conn.execute(text(f'PRAGMA table_info("{table_name}")')).fetchall()
                    columns = [str(r[1]) for r in col_rows]
                else:
                    col_rows = conn.execute(text(f"SHOW COLUMNS FROM `{table_name}`")).fetchall()
                    columns = [str(r[0]) for r in col_rows]
            except Exception:
                continue
            if not columns:
                continue
            meta = TABLE_METADATA.get(normalized, {})
            granted_tables[normalized] = {
                "table": table_name,
                "columns": columns,
                "category": meta.get("category", "TestCalibre Data"),
                "description": meta.get("description", f"Read-only table {table_name}"),
                "pk": meta.get("pk"),
                "project_col": meta.get("project_col"),
                "account_col": meta.get("account_col"),
                "relationships": meta.get("relationships", []),
            }
    return granted_tables


def format_schema_for_prompt(
    schema: dict[str, dict[str, Any]],
    defect_status_map: dict[str, str] | None = None,
    defect_severity_map: dict[str, str] | None = None,
) -> str:
    """Render compact, LLM-safe schema documentation for SQL generation."""
    lines = [
        "Approved read-only MySQL tables and columns (ONLY use these exact names):"
    ]
    for info in schema.values():
        cols = ", ".join(info["columns"])
        rel = "; ".join(info["relationships"]) if info["relationships"] else "none"
        lines.append(
            f"- {info['table']} ({info['description']}) | columns: [{cols}] | joins: {rel}"
        )
    if defect_status_map:
        lines.append(f"Defect s_d_status code mapping: {defect_status_map}")
    else:
        lines.append("Defect s_d_status codes are numeric (unmapped; return raw s_d_status counts/values rather than guessing names).")
    if defect_severity_map:
        lines.append(f"Defect s_d_severity code mapping: {defect_severity_map}")
    else:
        lines.append("Defect s_d_severity codes are numeric (unmapped; severitymaster has accountId, showstopper, high, medium, low).")
    return "\n".join(lines)
