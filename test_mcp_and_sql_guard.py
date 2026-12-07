import hashlib
import unittest
from types import SimpleNamespace

from sqlalchemy import create_engine, text

from app.agent import create_agent
from app.auth import Principal, authenticate
from app.mcp_client import MCPMySQLClient
from app.mysql_repository import MySQLRepository
from app.schema_catalog import SENSITIVE_TABLES
from app.sql_guard import SQLSafetyError, validate_and_bound_sql


def _build_test_settings():
    return SimpleNamespace(
        app_env="development",
        auth_mode="auto",
        demo_users={
            "demo": {
                "user_id": "demo-user-001",
                "password": "demo",
                "role": "QA Test Lead",
                "project_ids": ["3"],
            }
        },
        rbac_policy={
            "QA Test Lead": {
                "actions": [
                    "projects:read",
                    "releases:read",
                    "agent:use",
                    "project_health:read",
                    "execution:read",
                    "defects:read",
                    "test_cases:read",
                    "conversations:manage",
                ],
                "project_ids": ["3"],
            }
        },
        demo_project_ids=("3",),
        mysql_defect_status_map={},
        mysql_defect_severity_map={},
        ollama_enabled=False,
        ollama_base_url="",
        ollama_model="",
        ollama_allowed_hosts=(),
        gate_min_execution_coverage=None,
        gate_min_pass_rate=None,
        gate_max_open_high_defects=None,
        gate_max_active_blockers=None,
    )


def _seed_sqlite_testcal():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE accountuser (id INTEGER, username TEXT, email TEXT, password TEXT, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE role (id INTEGER, name TEXT)"))
        conn.execute(text("CREATE TABLE rolemapping (id INTEGER, principalId TEXT, roleId INTEGER)"))
        conn.execute(text("CREATE TABLE permission (id INTEGER, roleId INTEGER, moduleName TEXT, canRead INTEGER)"))
        conn.execute(text("CREATE TABLE s_project_members (id INTEGER, projectId INTEGER, userId INTEGER)"))
        conn.execute(text("CREATE TABLE s_project (s_p_id INTEGER, s_p_name TEXT, s_p_code TEXT, s_p_status TEXT, s_p_ragstatus TEXT, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE s_release (s_r_id INTEGER, projectId INTEGER, s_r_name TEXT, s_r_releaseId TEXT, s_r_status TEXT, s_r_activestatus TEXT, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE s_testsuite (s_ts_id INTEGER, s_ts_name TEXT, projectId INTEGER, releaseId INTEGER, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE s_testcase (s_t_id INTEGER, projectId INTEGER, releaseId INTEGER, s_t_testcasenum TEXT, name TEXT, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE s_testexecution (s_st_id INTEGER, testsuiteId INTEGER, testcaseId INTEGER, s_st_testresult TEXT, executionat TEXT, accountId INTEGER)"))
        conn.execute(text("CREATE TABLE s_defect (s_d_id INTEGER, projectId INTEGER, releaseId INTEGER, s_d_defectnum TEXT, s_d_severity TEXT, s_d_status TEXT, s_d_priority TEXT, accountId INTEGER)"))

        pw_hash = "sha256:" + hashlib.sha256(b"secret123").hexdigest()
        conn.execute(text("INSERT INTO accountuser VALUES (10, 'alice', 'alice@example.com', :pw, 1)"), {"pw": pw_hash})
        conn.execute(text("INSERT INTO accountuser VALUES (11, 'bob', 'bob@example.com', :pw, 1)"), {"pw": pw_hash})
        conn.execute(text("INSERT INTO role VALUES (5, 'QA Test Lead')"))
        conn.execute(text("INSERT INTO role VALUES (6, 'Restricted Viewer')"))
        conn.execute(text("INSERT INTO rolemapping VALUES (1, '10', 5)"))
        conn.execute(text("INSERT INTO rolemapping VALUES (2, '11', 6)"))
        conn.execute(text("INSERT INTO permission VALUES (1, 5, 'Project', 1), (2, 5, 'Release', 1), (3, 5, 'Execution', 1), (4, 5, 'TestCase', 1), (5, 5, 'Defect', 1)"))
        # Role 6 only has read access to Project & Release, NOT Defect.
        conn.execute(text("INSERT INTO permission VALUES (6, 6, 'Project', 1), (7, 6, 'Release', 1), (8, 6, 'Defect', 0)"))
        conn.execute(text("INSERT INTO s_project_members VALUES (1, 3, 10), (2, 3, 11)"))

        conn.execute(text("INSERT INTO s_project VALUES (3, 'Core Project', 'TCCP', 'Pending', 'Green', 1)"))
        conn.execute(text("INSERT INTO s_release VALUES (3, 3, 'Release 1', 'R1', 'Ready', 'Active', 1)"))
        conn.execute(text("INSERT INTO s_testsuite VALUES (2, 'UAT', 3, 3, 1)"))
        conn.execute(text("INSERT INTO s_testcase VALUES (1, 3, 3, 'TC-1', 'Login flow', 1)"))
        conn.execute(text("INSERT INTO s_testcase VALUES (2, 3, 3, 'TC-2', 'Checkout flow', 1)"))
        conn.execute(text("INSERT INTO s_testexecution VALUES (1, 2, 1, 'Pass', '2026-12-01', 1)"))
        conn.execute(text("INSERT INTO s_testexecution VALUES (2, 2, 2, 'Fail', '2026-12-01', 1)"))
        conn.execute(text("INSERT INTO s_defect VALUES (1, 3, 3, 'DEF-1', '1', '1', 'Low', 1)"))
    return engine


class MCPSQLGuardAndAuthTests(unittest.TestCase):
    def test_sql_guard_blocks_sensitive_tables_dml_and_cross_project_queries(self):
        allowed = {"s_project", "s_release", "s_defect", "s_testcase"}
        for bad_sql in (
            "SELECT id, username FROM accountuser WHERE projectId = 3",
            "DELETE FROM s_defect WHERE projectId = 3",
            "SELECT s_d_id FROM s_defect WHERE projectId = 999",
            "SELECT * FROM s_defect WHERE projectId = 3",
            "SELECT s_d_id FROM s_defect WHERE projectId = 3; DROP TABLE s_defect",
            "SELECT s_d_id FROM s_defect WHERE projectId = 3 -- comment",
        ):
            with self.subTest(sql=bad_sql):
                with self.assertRaises(SQLSafetyError):
                    validate_and_bound_sql(bad_sql, allowed, project_id="3")

    def test_sql_guard_enforces_limit_on_valid_scoped_select(self):
        safe = validate_and_bound_sql(
            "SELECT s_d_id, s_d_defectnum FROM s_defect WHERE projectId = 3 AND releaseId = 3 LIMIT 5000",
            {"s_defect"},
            project_id="3",
            max_rows=200,
        )
        self.assertTrue(safe.endswith("LIMIT 200"))

        bounded = validate_and_bound_sql(
            "SELECT s_p_id, s_p_name FROM s_project WHERE s_p_id = 3",
            {"s_project"},
            project_id="3",
            max_rows=200,
        )
        self.assertTrue(bounded.endswith("LIMIT 200"))

    def test_mcp_schema_excludes_sensitive_tables_and_executes_scoped_sql(self):
        engine = _seed_sqlite_testcal()
        self.addCleanup(engine.dispose)
        settings = _build_test_settings()
        client = MCPMySQLClient(settings, engine=engine)

        tools = [tool["name"] for tool in client.list_tools()]
        self.assertEqual(tools, ["get_schema_context", "execute_readonly_sql"])

        schema_ctx = client.get_schema_context()
        for sensitive in SENSITIVE_TABLES:
            self.assertNotIn(sensitive, schema_ctx["tables"])
        self.assertIn("s_defect", schema_ctx["tables"])

        ok_res = client.execute_readonly_sql(
            "SELECT s_d_id, s_d_defectnum FROM s_defect WHERE projectId = 3",
            project_id="3",
        )
        self.assertFalse(ok_res["is_error"])
        self.assertEqual(ok_res["row_count"], 1)
        self.assertEqual(ok_res["rows"][0]["s_d_defectnum"], "DEF-1")

        blocked_res = client.execute_readonly_sql(
            "SELECT id, password FROM accountuser WHERE projectId = 3",
            project_id="3",
        )
        self.assertTrue(blocked_res["is_error"])

    def test_mysql_accountuser_authentication_resolves_role_and_projects(self):
        engine = _seed_sqlite_testcal()
        self.addCleanup(engine.dispose)
        settings = _build_test_settings()
        repo = object.__new__(MySQLRepository)
        repo._status_map = {}
        repo._severity_map = {}
        repo.defect_mappings_ready = False
        repo._engine = engine

        principal = authenticate("alice", "secret123", settings, repository=repo)
        self.assertIsNotNone(principal)
        self.assertEqual(principal.auth_source, "mysql")
        self.assertEqual(principal.role, "QA Test Lead")
        self.assertIn("3", principal.allowed_project_ids)

        bad_pw = authenticate("alice", "wrong", settings, repository=repo)
        self.assertIsNone(bad_pw)

        # Verify dynamic permissions derived from MySQL `permission` table for Role 6
        bob = authenticate("bob", "secret123", settings, repository=repo)
        self.assertIsNotNone(bob)
        self.assertEqual(bob.role, "Restricted Viewer")
        self.assertIn("projects:read", bob.permissions)
        self.assertIn("releases:read", bob.permissions)
        self.assertNotIn("defects:read", bob.permissions)

        # Ensure MCP client enforces bob's role permissions (blocks s_defect)
        mcp_client = MCPMySQLClient(settings, engine=engine)
        bob_schema = mcp_client.get_schema_context(allowed_tables=["s_project", "s_release"])
        self.assertNotIn("s_defect", bob_schema["tables"])
        denied_sql = mcp_client.execute_readonly_sql(
            "SELECT s_d_id FROM s_defect WHERE projectId = 3",
            project_id="3",
            allowed_tables=["s_project", "s_release"],
        )
        self.assertTrue(denied_sql["is_error"])

    def test_agent_nl_to_sql_mcp_pipeline_end_to_end(self):
        engine = _seed_sqlite_testcal()
        self.addCleanup(engine.dispose)
        settings = _build_test_settings()
        repo = object.__new__(MySQLRepository)
        repo._status_map = {}
        repo._severity_map = {}
        repo.defect_mappings_ready = False
        repo._engine = engine

        mcp_client = MCPMySQLClient(settings, engine=engine)
        agent = create_agent(repo, settings, mcp_client=mcp_client)
        principal = Principal(
            user_id="10",
            username="alice",
            role="QA Test Lead",
            permissions=frozenset({"projects:read", "releases:read", "agent:use", "execution:read", "defects:read", "test_cases:read"}),
            allowed_project_ids=frozenset({"3"}),
            auth_source="mysql",
        )
        result = agent.invoke(
            {
                "question": "Show defects",
                "project_id": "3",
                "release_id": "3",
                "principal": principal,
                "history": [],
            }
        )
        self.assertEqual(result["intent"], "defects")
        self.assertIn("execute_readonly_sql", result["mcp_tools"])
        self.assertIn("FROM s_defect", result["generated_sql"])
        self.assertEqual(len(result["sql_rows"]), 1)
        self.assertIn("DEF-1", result["answer"])


if __name__ == "__main__":
    unittest.main()
