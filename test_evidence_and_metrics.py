import unittest
from types import SimpleNamespace

from sqlalchemy import create_engine, text

from app.agent import _deterministic_answer
from app.guardrails import GuardrailViolation, validate_model_draft, validate_output
from app.metrics import compute_metrics, evaluate_gates
from app.mysql_repository import MySQLRepository
from app.repository import SyntheticRepository


class EvidenceAndMetricsAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.repository = SyntheticRepository()
        self.settings_without_thresholds = SimpleNamespace(
            gate_min_execution_coverage=None,
            gate_min_pass_rate=None,
            gate_max_open_high_defects=None,
            gate_max_active_blockers=None,
        )

    def test_fixture_metrics_reconcile_to_source_counts(self):
        summary = self.repository.get_release_summary("TC-DEMO-PAY", "TC-DEMO-PAY-R1")["release"]
        defects = self.repository.list_defects("TC-DEMO-PAY", "TC-DEMO-PAY-R1")

        metrics = compute_metrics(summary, defects)

        self.assertEqual(metrics["planned_tests"], 100)
        self.assertEqual(metrics["passed_tests"] + metrics["failed_tests"] + metrics["blocked_tests"] + metrics["not_executed_tests"], 100)
        self.assertEqual(metrics["execution_coverage_pct"], 90.0)
        self.assertEqual(metrics["pass_rate_pct"], 93.3)
        self.assertEqual(metrics["open_high_or_showstopper_defects"], 2)
        self.assertEqual(metrics["active_blockers"], 1)

    def test_missing_thresholds_do_not_create_a_gate_decision(self):
        summary = self.repository.get_release_summary("TC-DEMO-PAY", "TC-DEMO-PAY-R1")["release"]
        defects = self.repository.list_defects("TC-DEMO-PAY", "TC-DEMO-PAY-R1")
        gates = evaluate_gates(compute_metrics(summary, defects), self.settings_without_thresholds)

        self.assertEqual(gates["status"], "Assessment Incomplete")
        self.assertEqual(gates["human_approval"], "Required")
        self.assertTrue(all(check["status"] == "pending" for check in gates["checks"].values()))

    def test_zero_denominators_are_not_divided_or_reported_as_zero_percent(self):
        summary = {"execution": {"planned": 0, "passed": 0, "failed": 0, "blocked": 0, "not_executed": 0}, "active_blockers": []}
        metrics = compute_metrics(summary, [])

        self.assertIsNone(metrics["execution_coverage_pct"])
        self.assertIsNone(metrics["pass_rate_pct"])
        self.assertEqual(evaluate_gates(metrics, self.settings_without_thresholds)["status"], "Assessment Incomplete")

    def test_empty_filter_results_are_explicit_and_do_not_add_records(self):
        rows = self.repository.list_defects(
            "TC-DEMO-PAY", "TC-DEMO-PAY-R1", severity="High", status="Open", age_days=100
        )

        self.assertEqual(rows, [])

    def test_factual_answer_requires_source_ids_and_retrieval_time(self):
        with self.assertRaises(GuardrailViolation):
            validate_output("There are 84 passing cases.", [], "2026-01-01T00:00:00+00:00")
        with self.assertRaises(GuardrailViolation):
            validate_output("There are 84 passing cases.", ["SYN-EXEC-R1-I3"], "")

    def test_model_draft_cannot_add_numbers_or_ids_outside_backend_evidence(self):
        self.assertFalse(validate_model_draft("There are 84 passing tests.", "Assessment Incomplete"))
        self.assertFalse(validate_model_draft("Record SYN-DEF-999 is resolved.", "Assessment Incomplete"))
        self.assertTrue(validate_model_draft("The assessment is incomplete pending approved gate settings.", "Assessment Incomplete"))

    def test_compute_metrics_handles_missing_active_blockers(self):
        summary = {"execution": {"planned": 25, "passed": 18, "failed": 7, "blocked": 0, "not_executed": 0}}
        metrics = compute_metrics(summary, [])
        self.assertEqual(metrics["open_high_or_showstopper_defects"], 0)
        self.assertIsNone(metrics["active_blockers"])

    def test_deterministic_defect_answer_stays_within_output_guardrail_for_200_defects(self):
        defects = [
            {
                "defect_id": f"TCCP-D{idx}",
                "severity": "Unmapped severity code 1",
                "status": "Unmapped status code 1",
                "title": f"TCCP-D{idx}",
                "source_id": f"MYSQL:s_defect:{idx}",
            }
            for idx in range(1, 201)
        ]
        answer = _deterministic_answer(
            {
                "intent": "defects",
                "data": {"defects": defects, "defect_summary": {"total": 646}},
                "metrics": {},
                "gates": {"status": "Not evaluated", "checks": {}},
            }
        )
        self.assertLessEqual(len(answer), 1800)
        self.assertIn("646", answer)
        validate_output(answer, [d["source_id"] for d in defects], "2026-12-05T00:00:00+00:00")

    def test_mysql_repository_handles_more_than_200_defects_and_test_cases(self):
        repo = object.__new__(MySQLRepository)
        repo._status_map = {"1": "Open", "5": "Closed"}
        repo._severity_map = {"1": "Low", "2": "High"}
        repo.defect_mappings_ready = True
        repo._engine = create_engine("sqlite:///:memory:")
        with repo._engine.begin() as conn:
            conn.execute(text("CREATE TABLE s_project (s_p_id INTEGER, s_p_name TEXT, s_p_code TEXT, s_p_status TEXT, s_p_ragstatus TEXT, accountId INTEGER)"))
            conn.execute(text("CREATE TABLE s_release (s_r_id INTEGER, projectId INTEGER, s_r_name TEXT, s_r_releaseId TEXT, s_r_status TEXT, s_r_activestatus TEXT, accountId INTEGER)"))
            conn.execute(text("CREATE TABLE s_testsuite (s_ts_id INTEGER, s_ts_name TEXT, projectId INTEGER, releaseId INTEGER, accountId INTEGER)"))
            conn.execute(text("CREATE TABLE s_testcase (s_t_id INTEGER, projectId INTEGER, releaseId INTEGER, s_t_testcasenum TEXT, name TEXT, accountId INTEGER)"))
            conn.execute(text("CREATE TABLE s_testexecution (s_st_id INTEGER, testsuiteId INTEGER, testcaseId INTEGER, s_st_testresult TEXT, executionat TEXT, accountId INTEGER)"))
            conn.execute(text("CREATE TABLE s_defect (s_d_id INTEGER, projectId INTEGER, releaseId INTEGER, s_d_defectnum TEXT, s_d_severity TEXT, s_d_status TEXT, s_d_priority TEXT, accountId INTEGER)"))
            conn.execute(text("INSERT INTO s_project VALUES (3, 'Core', 'TCCP', 'Pending', 'Green', 1)"))
            conn.execute(text("INSERT INTO s_release VALUES (3, 3, 'R1', 'R1', 'Ready', 'Active', 1)"))
            conn.execute(text("INSERT INTO s_testsuite VALUES (2, 'UAT Suite', 3, 3, 1)"))
            for i in range(1, 251):
                conn.execute(text("INSERT INTO s_testcase VALUES (:id, 3, 3, :num, :name, 1)"), {"id": i, "num": f"TC-{i}", "name": f"Case {i}"})
                res = "Fail" if i <= 5 else "Pass"
                conn.execute(text("INSERT INTO s_testexecution VALUES (:id, 2, :tc, :res, '2026-12-01', 1)"), {"id": i, "tc": i, "res": res})
            for i in range(1, 251):
                sev = "2" if i in (1, 2) else "1"
                stat = "1" if i != 2 else "5"
                conn.execute(text("INSERT INTO s_defect VALUES (:id, 3, 3, :num, :sev, :stat, 'Low', 1)"), {"id": i, "num": f"DEF-{i}", "sev": sev, "stat": stat})

        summary = repo.get_release_summary("3", "3")["release"]
        self.assertEqual(summary["execution"]["planned"], 250)
        self.assertEqual(summary["execution"]["passed"], 245)
        self.assertEqual(summary["execution"]["failed"], 5)
        self.assertEqual(len(repo.list_test_cases("3", "3", status="Failed")), 5)
        self.assertEqual(len(repo.list_defects("3", "3")), 200)
        high_open = repo.list_defects("3", "3", severity="High", status="Open")
        self.assertEqual(len(high_open), 1)
        self.assertEqual(high_open[0]["defect_id"], "DEF-1")
        defect_summary = repo.get_defect_summary("3", "3")
        self.assertEqual(defect_summary["total"], 250)
        self.assertEqual(defect_summary["open_high_or_showstopper"], 1)


if __name__ == "__main__":
    unittest.main()
