from __future__ import annotations

from copy import deepcopy
from typing import Any, Optional


class SyntheticRepository:
    """Read-only fixture repository used until approved Test Calibre schema access exists."""

    def __init__(self) -> None:
        self._project = {
            "project_id": "TC-DEMO-PAY",
            "name": "Payments (Synthetic Demo)",
            "status": "In Progress",
            "rag": "Amber",
            "owner": "Synthetic QA Lead",
            "target_date": "2026-12-18",
            "source_id": "SYN-PROJ-001",
        }
        self._release = {
            "release_id": "TC-DEMO-PAY-R1",
            "name": "R1",
            "source_id": "SYN-REL-R1",
            "scope": "Latest synthetic UAT iteration",
            "execution": {
                "planned": 100,
                "passed": 84,
                "failed": 6,
                "blocked": 4,
                "not_executed": 6,
                "suite": "UAT",
                "iteration": "Iteration 3",
                "source_id": "SYN-EXEC-R1-I3",
            },
            "active_blockers": [
                {"blocker_id": "SYN-BLK-001", "title": "Payment gateway test environment", "status": "Active"}
            ],
        }
        self._defects = [
            {"defect_id": "SYN-DEF-101", "severity": "High", "status": "Open", "title": "Refund response timeout", "module": "Refunds", "assignee": "Synthetic Team A", "age_days": 9, "source_id": "SYN-DEF-101"},
            {"defect_id": "SYN-DEF-102", "severity": "High", "status": "Open", "title": "Intermittent authorization failure", "module": "Payments", "assignee": "Synthetic Team B", "age_days": 3, "source_id": "SYN-DEF-102"},
            {"defect_id": "SYN-DEF-103", "severity": "Medium", "status": "Closed", "title": "Receipt label formatting", "module": "Receipts", "assignee": "Synthetic Team A", "age_days": 12, "source_id": "SYN-DEF-103"},
        ]
        self._test_cases = [
            {"case_id": "SYN-TC-001", "title": "Successful card payment", "status": "Passed", "suite": "UAT", "iteration": "Iteration 3", "source_id": "SYN-TC-001"},
            {"case_id": "SYN-TC-002", "title": "Refund after settlement", "status": "Failed", "suite": "UAT", "iteration": "Iteration 3", "source_id": "SYN-TC-002"},
            {"case_id": "SYN-TC-003", "title": "Payment with expired card", "status": "Failed", "suite": "UAT", "iteration": "Iteration 3", "source_id": "SYN-TC-003"},
            {"case_id": "SYN-TC-004", "title": "Payment gateway unavailable", "status": "Blocked", "suite": "UAT", "iteration": "Iteration 3", "source_id": "SYN-TC-004"},
        ]

    def list_projects(self, allowed_project_ids: tuple[str, ...]) -> list[dict[str, Any]]:
        if self._project["project_id"] not in allowed_project_ids:
            return []
        return [deepcopy(self._project)]

    def get_project(self, project_id: str) -> dict[str, Any]:
        if project_id != self._project["project_id"]:
            raise KeyError(project_id)
        return deepcopy(self._project)

    def list_releases(self, project_id: str) -> list[dict[str, Any]]:
        self.get_project(project_id)
        return [{key: value for key, value in deepcopy(self._release).items() if key in {"release_id", "name", "source_id"}}]

    def get_release_summary(self, project_id: str, release_id: str) -> dict[str, Any]:
        self._check_scope(project_id, release_id)
        return {"project": self.get_project(project_id), "release": deepcopy(self._release)}

    def list_defects(
        self,
        project_id: str,
        release_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        age_days: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        self._check_scope(project_id, release_id)
        rows = deepcopy(self._defects)
        if severity:
            rows = [row for row in rows if row["severity"].casefold() == severity.casefold()]
        if status:
            rows = [row for row in rows if row["status"].casefold() == status.casefold()]
        if age_days is not None:
            rows = [row for row in rows if row["age_days"] >= age_days]
        return rows[:200]

    def list_test_cases(self, project_id: str, release_id: str, status: Optional[str] = None) -> list[dict[str, Any]]:
        self._check_scope(project_id, release_id)
        rows = deepcopy(self._test_cases)
        if status:
            rows = [row for row in rows if row["status"].casefold() == status.casefold()]
        return rows[:200]

    @staticmethod
    def _check_scope(project_id: str, release_id: str) -> None:
        if project_id != "TC-DEMO-PAY" or release_id != "TC-DEMO-PAY-R1":
            raise KeyError((project_id, release_id))
