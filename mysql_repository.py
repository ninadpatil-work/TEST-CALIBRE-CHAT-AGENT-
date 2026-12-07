from __future__ import annotations

from typing import Any, Optional

from sqlalchemy import bindparam, create_engine, text
from sqlalchemy.engine import URL

from app.config import Settings


class MySQLRepository:
    """Read-only Test Calibre adapter using fixed, parameterized SELECTs."""

    source_prefix = "MYSQL"

    def __init__(self, settings: Settings) -> None:
        self._status_map = settings.mysql_defect_status_map
        self._severity_map = settings.mysql_defect_severity_map
        self.defect_mappings_ready = bool(self._status_map and self._severity_map)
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
            connect_args={"connect_timeout": 5, "init_command": "SET SESSION TRANSACTION READ ONLY"},
        )

    def _all(self, sql: str, params: dict[str, Any], expanding: tuple[str, ...] = ()) -> list[dict[str, Any]]:
        stmt = text(sql)
        for name in expanding:
            stmt = stmt.bindparams(bindparam(name, expanding=True))
        with self._engine.connect() as connection:
            rows = connection.execute(stmt, params).mappings().fetchmany(201)
        if len(rows) > 200:
            raise ValueError("This query returned more than 200 rows. Narrow the project or release scope.")
        return [dict(row) for row in rows]

    def _scalar(self, sql: str, params: dict[str, Any]) -> Any:
        with self._engine.connect() as connection:
            return connection.execute(text(sql), params).scalar_one()

    @staticmethod
    def _project_id(value: str) -> int:
        try:
            result = int(value)
        except (TypeError, ValueError):
            raise KeyError(value) from None
        if result < 1:
            raise KeyError(value)
        return result

    def _project_row(self, project_id: str) -> dict[str, Any]:
        rows = self._all(
            "SELECT s_p_id, s_p_name, s_p_code, s_p_status, s_p_ragstatus, accountId "
            "FROM s_project WHERE s_p_id=:project_id LIMIT 2",
            {"project_id": self._project_id(project_id)},
        )
        if len(rows) != 1:
            raise KeyError(project_id)
        return rows[0]

    @staticmethod
    def _project(row: dict[str, Any]) -> dict[str, Any]:
        project_id = str(row["s_p_id"])
        return {
            "project_id": project_id,
            "name": row.get("s_p_name") or row.get("s_p_code") or project_id,
            "status": row.get("s_p_status") or "Unknown",
            "rag": row.get("s_p_ragstatus") or "Unknown",
            "owner": None,
            "target_date": None,
            "source_id": f"MYSQL:s_project:{project_id}",
        }

    def list_projects(self, allowed_project_ids: tuple[str, ...]) -> list[dict[str, Any]]:
        projects: list[dict[str, Any]] = []
        for project_id in allowed_project_ids:
            try:
                projects.append(self._project(self._project_row(project_id)))
            except KeyError:
                continue
        return projects

    def get_project(self, project_id: str) -> dict[str, Any]:
        return self._project(self._project_row(project_id))

    def _release_row(self, project_id: str, release_id: str) -> dict[str, Any]:
        rows = self._all(
            "SELECT r.s_r_id, r.projectId, r.s_r_name, r.s_r_releaseId, r.s_r_status, "
            "r.s_r_activestatus, r.accountId FROM s_release r "
            "JOIN s_project p ON p.s_p_id=r.projectId AND p.accountId=r.accountId "
            "WHERE p.s_p_id=:project_id AND r.s_r_id=:release_id LIMIT 2",
            {"project_id": self._project_id(project_id), "release_id": self._project_id(release_id)},
        )
        if len(rows) != 1:
            raise KeyError((project_id, release_id))
        return rows[0]

    def ensure_release_exists(self, project_id: str, release_id: str) -> None:
        self._release_row(project_id, release_id)

    @staticmethod
    def _release(row: dict[str, Any]) -> dict[str, Any]:
        release_id = str(row["s_r_id"])
        return {
            "release_id": release_id,
            "name": row.get("s_r_name") or row.get("s_r_releaseId") or release_id,
            "source_id": f"MYSQL:s_release:{release_id}",
        }

    def list_releases(self, project_id: str) -> list[dict[str, Any]]:
        self._project_row(project_id)
        rows = self._all(
            "SELECT r.s_r_id, r.s_r_name, r.s_r_releaseId FROM s_release r "
            "JOIN s_project p ON p.s_p_id=r.projectId AND p.accountId=r.accountId "
            "WHERE p.s_p_id=:project_id ORDER BY r.s_r_id DESC LIMIT 200",
            {"project_id": self._project_id(project_id)},
        )
        return [self._release(row) for row in rows]

    def get_release_summary(self, project_id: str, release_id: str) -> dict[str, Any]:
        project = self.get_project(project_id)
        release_row = self._release_row(project_id, release_id)
        pid = self._project_id(project_id)
        rid = self._project_id(release_id)
        planned = int(
            self._scalar(
                "SELECT COUNT(*) FROM s_testcase t "
                "JOIN s_project p ON p.s_p_id=t.projectId AND p.accountId=t.accountId "
                "WHERE p.s_p_id=:project_id AND t.releaseId=:release_id",
                {"project_id": pid, "release_id": rid},
            )
            or 0
        )
        grouped = self._all(
            "WITH scoped AS ("
            "SELECT e.testcaseId, e.s_st_testresult, "
            "ROW_NUMBER() OVER (PARTITION BY e.testcaseId ORDER BY e.executionat DESC, e.s_st_id DESC) AS rn "
            "FROM s_testexecution e "
            "JOIN s_testsuite ts ON ts.s_ts_id=e.testsuiteId AND ts.accountId=e.accountId "
            "JOIN s_project p ON p.s_p_id=ts.projectId AND p.accountId=ts.accountId "
            "JOIN s_testcase t ON t.s_t_id=e.testcaseId AND t.projectId=ts.projectId "
            "AND t.releaseId=ts.releaseId AND t.accountId=p.accountId "
            "WHERE p.s_p_id=:project_id AND ts.releaseId=:release_id"
            ") "
            "SELECT s_st_testresult, COUNT(*) AS cnt FROM scoped WHERE rn=1 GROUP BY s_st_testresult LIMIT 200",
            {"project_id": pid, "release_id": rid},
        )
        counts = {"passed": 0, "failed": 0, "blocked": 0}
        other_statuses: dict[str, int] = {}
        executed_total = 0
        for row in grouped:
            cnt = int(row.get("cnt") or 0)
            executed_total += cnt
            raw = str(row.get("s_st_testresult") or "").strip()
            key = raw.casefold()
            if key == "pass":
                counts["passed"] += cnt
            elif key == "fail":
                counts["failed"] += cnt
            elif key == "block":
                counts["blocked"] += cnt
            else:
                other_statuses[raw or "(blank)"] = other_statuses.get(raw or "(blank)", 0) + cnt
        release = self._release(release_row)
        release.update({
            "scope": "Latest execution record per testcase across suites in this release",
            "execution": {
                "planned": planned,
                **counts,
                "not_executed": max(0, planned - executed_total),
                "suite": "All suites",
                "iteration": "Latest execution per testcase",
                "unmapped_statuses": other_statuses,
                "source_id": f"MYSQL:s_testcase+s_testexecution:project={project_id}:release={release_id}",
            },
        })
        return {"project": project, "release": release}

    def list_test_cases(self, project_id: str, release_id: str, status: Optional[str] = None) -> list[dict[str, Any]]:
        self._release_row(project_id, release_id)
        pid = self._project_id(project_id)
        rid = self._project_id(release_id)
        params: dict[str, Any] = {"project_id": pid, "release_id": rid}
        status_clause = ""
        if status:
            target = {"passed": "pass", "failed": "fail", "blocked": "block"}.get(
                status.casefold(), status.casefold()
            )
            if target == "unclassified":
                status_clause = " AND LOWER(TRIM(COALESCE(s.s_st_testresult, ''))) = ''"
            else:
                status_clause = " AND LOWER(TRIM(COALESCE(s.s_st_testresult, ''))) = :target_status"
                params["target_status"] = target
        rows = self._all(
            "WITH scoped AS ("
            "SELECT e.s_st_id, e.testcaseId, e.testsuiteId, e.s_st_testresult, "
            "ROW_NUMBER() OVER (PARTITION BY e.testcaseId ORDER BY e.executionat DESC, e.s_st_id DESC) AS rn "
            "FROM s_testexecution e "
            "JOIN s_testsuite ts ON ts.s_ts_id=e.testsuiteId AND ts.accountId=e.accountId "
            "JOIN s_project p ON p.s_p_id=ts.projectId AND p.accountId=ts.accountId "
            "JOIN s_testcase t ON t.s_t_id=e.testcaseId AND t.projectId=ts.projectId "
            "AND t.releaseId=ts.releaseId AND t.accountId=p.accountId "
            "WHERE p.s_p_id=:project_id AND ts.releaseId=:release_id"
            ") "
            "SELECT t.s_t_id, t.s_t_testcasenum, t.name, s.s_st_id, s.s_st_testresult, ts.s_ts_name "
            "FROM s_testcase t "
            "JOIN s_project p ON p.s_p_id=t.projectId AND p.accountId=t.accountId "
            "LEFT JOIN scoped s ON s.testcaseId=t.s_t_id AND s.rn=1 "
            "LEFT JOIN s_testsuite ts ON ts.s_ts_id=s.testsuiteId AND ts.accountId=p.accountId "
            "WHERE p.s_p_id=:project_id AND t.releaseId=:release_id"
            + status_clause
            + " ORDER BY t.s_t_id DESC LIMIT 200",
            params,
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            case_id = int(row["s_t_id"])
            raw = str(row.get("s_st_testresult") or "").strip()
            normalized = {"pass": "Passed", "fail": "Failed", "block": "Blocked"}.get(
                raw.casefold(), raw or "Unclassified"
            )
            result.append({
                "case_id": str(row.get("s_t_testcasenum") or case_id),
                "title": row.get("name") or row.get("s_t_testcasenum") or f"Test case {case_id}",
                "status": normalized,
                "suite": row.get("s_ts_name") or "Not available in approved columns",
                "iteration": "Latest execution",
                "source_id": f"MYSQL:s_testcase:{case_id}" + (f"+s_testexecution:{row['s_st_id']}" if row.get("s_st_id") else ""),
            })
        return result

    def get_defect_summary(self, project_id: str, release_id: str) -> dict[str, Any]:
        self._release_row(project_id, release_id)
        rows = self._all(
            "SELECT d.s_d_severity, d.s_d_status, COUNT(*) AS cnt "
            "FROM s_defect d JOIN s_project p ON p.s_p_id=d.projectId AND p.accountId=d.accountId "
            "WHERE p.s_p_id=:project_id AND d.releaseId=:release_id "
            "GROUP BY d.s_d_severity, d.s_d_status LIMIT 200",
            {"project_id": self._project_id(project_id), "release_id": self._project_id(release_id)},
        )
        total = 0
        has_unmapped = False
        open_high = 0
        open_total = 0
        status_unmapped = not bool(self._status_map)
        severity_counts: dict[str, int] = {}
        status_counts: dict[str, int] = {}
        for row in rows:
            cnt = int(row.get("cnt") or 0)
            total += cnt
            sev_code = str(row.get("s_d_severity") or "")
            stat_code = str(row.get("s_d_status") or "")
            sev_key = self._severity_map.get(sev_code) or (sev_code or "(blank)")
            stat_key = self._status_map.get(stat_code) or (stat_code or "(blank)")
            severity_counts[sev_key] = severity_counts.get(sev_key, 0) + cnt
            status_counts[stat_key] = status_counts.get(stat_key, 0) + cnt
            sev_label = self._severity_map.get(sev_code)
            stat_label = self._status_map.get(stat_code)
            if sev_label is None or stat_label is None:
                has_unmapped = True
            if stat_label is None:
                status_unmapped = True
            elif stat_label.casefold() == "open":
                open_total += cnt
                if sev_label is not None and sev_label.casefold() in {"high", "showstopper"}:
                    open_high += cnt
        return {
            "total": total,
            "has_unmapped_codes": has_unmapped,
            "open_high_or_showstopper": None if (not self.defect_mappings_ready or has_unmapped) else open_high,
            "open_total": None if status_unmapped else open_total,
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "source_id": f"MYSQL:s_defect:project={project_id}:release={release_id}",
        }

    def list_defects(
        self,
        project_id: str,
        release_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        age_days: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        if age_days is not None:
            raise ValueError("Defect age filtering is unavailable because the read-only account is not granted a creation-date column.")
        self._release_row(project_id, release_id)
        pid = self._project_id(project_id)
        rid = self._project_id(release_id)
        if severity or status:
            distinct_codes = self._all(
                "SELECT DISTINCT d.s_d_severity, d.s_d_status "
                "FROM s_defect d JOIN s_project p ON p.s_p_id=d.projectId AND p.accountId=d.accountId "
                "WHERE p.s_p_id=:project_id AND d.releaseId=:release_id LIMIT 200",
                {"project_id": pid, "release_id": rid},
            )
            if severity and (not self._severity_map or any(str(row.get("s_d_severity") or "") not in self._severity_map for row in distinct_codes)):
                raise ValueError("Defect severity mappings are incomplete for this release; filtering was stopped safely.")
            if status and (not self._status_map or any(str(row.get("s_d_status") or "") not in self._status_map for row in distinct_codes)):
                raise ValueError("Defect status mappings are incomplete for this release; filtering was stopped safely.")

        params: dict[str, Any] = {"project_id": pid, "release_id": rid}
        expanding_params: list[str] = []
        where_clauses = ["p.s_p_id=:project_id", "d.releaseId=:release_id"]
        if severity:
            severity_codes = [code for code, label in self._severity_map.items() if label.casefold() == severity.casefold()]
            if not severity_codes:
                return []
            where_clauses.append("d.s_d_severity IN :severity_codes")
            params["severity_codes"] = severity_codes
            expanding_params.append("severity_codes")
        if status:
            status_codes = [code for code, label in self._status_map.items() if label.casefold() == status.casefold()]
            if not status_codes:
                return []
            where_clauses.append("d.s_d_status IN :status_codes")
            params["status_codes"] = status_codes
            expanding_params.append("status_codes")

        rows = self._all(
            "SELECT d.s_d_id, d.s_d_defectnum, d.s_d_severity, d.s_d_status, d.s_d_priority "
            "FROM s_defect d JOIN s_project p ON p.s_p_id=d.projectId AND p.accountId=d.accountId "
            "WHERE " + " AND ".join(where_clauses) + " ORDER BY d.s_d_id DESC LIMIT 200",
            params,
            expanding=tuple(expanding_params),
        )
        defects: list[dict[str, Any]] = []
        for row in rows:
            severity_code = str(row.get("s_d_severity") or "")
            status_code = str(row.get("s_d_status") or "")
            severity_label = self._severity_map.get(severity_code, f"Unmapped severity code {severity_code or '(blank)'}")
            status_label = self._status_map.get(status_code, f"Unmapped status code {status_code or '(blank)'}")
            defect_id = str(row["s_d_id"])
            defects.append({
                "defect_id": str(row.get("s_d_defectnum") or defect_id),
                "severity": severity_label,
                "status": status_label,
                "title": str(row.get("s_d_defectnum") or f"Defect {defect_id}"),
                "module": "Not available in approved columns",
                "assignee": "Not available in approved columns",
                "age_days": None,
                "source_id": f"MYSQL:s_defect:{defect_id}",
            })
        return defects

    # ------------------------------------------------------------------
    # MySQL User Authentication, Role Permissions & Project Membership
    # ------------------------------------------------------------------
    def get_auth_user_by_username(self, username: str) -> Optional[dict[str, Any]]:
        """Look up a TestCalibre user in `accountuser` + `rolemapping` + `role` + permissions + `s_project_members`.

        Requires read-only SELECT grants on those tables; raises PermissionError if the
        MySQL account (`tc_copilot_ro`) has not been granted access yet.
        """
        from sqlalchemy.exc import OperationalError, ProgrammingError

        try:
            users = self._all(
                "SELECT u.id, u.username, u.email, u.password, u.accountId "
                "FROM accountuser u "
                "WHERE u.username = :username OR u.email = :username LIMIT 2",
                {"username": username},
            )
            if len(users) != 1:
                return None
            return self._hydrate_auth_user(users[0])
        except (OperationalError, ProgrammingError) as error:
            raise PermissionError(
                "MySQL user tables (accountuser/role/rolemapping/s_project_members) are not accessible to tc_copilot_ro."
            ) from error

    def get_auth_user_by_id(self, user_id: str) -> Optional[dict[str, Any]]:
        """Re-fetch an authenticated user by ID on each protected request."""
        from sqlalchemy.exc import OperationalError, ProgrammingError

        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        try:
            users = self._all(
                "SELECT u.id, u.username, u.email, u.password, u.accountId "
                "FROM accountuser u WHERE u.id = :uid LIMIT 2",
                {"uid": uid},
            )
            if len(users) != 1:
                return None
            return self._hydrate_auth_user(users[0])
        except (OperationalError, ProgrammingError) as error:
            raise PermissionError(
                "MySQL user tables (accountuser/role/rolemapping/s_project_members) are not accessible to tc_copilot_ro."
            ) from error

    def _hydrate_auth_user(self, user_row: dict[str, Any]) -> dict[str, Any]:
        """Resolve role(s), DB-granted permissions, and project memberships for an `accountuser` row."""
        from sqlalchemy.exc import OperationalError, ProgrammingError

        uid = int(user_row["id"])
        account_id = str(user_row.get("accountId") or "")

        # 1. Resolve role IDs and role names via rolemapping -> role
        role_rows = self._all(
            "SELECT r.id, r.name FROM role r "
            "JOIN rolemapping rm ON rm.roleId = r.id "
            "WHERE rm.principalId = :uid LIMIT 10",
            {"uid": str(uid)},
        )
        role_ids = [int(row["id"]) for row in role_rows if row.get("id") is not None]
        role_name = str(role_rows[0]["name"]) if role_rows else ""

        # 2. Resolve assigned project IDs from s_project_members (row-level visibility)
        member_rows = self._all(
            "SELECT DISTINCT projectId FROM s_project_members WHERE userId = :uid LIMIT 200",
            {"uid": uid},
        )
        project_ids = [str(row["projectId"]) for row in member_rows if row.get("projectId") is not None]

        # If Admin role has tenant-wide visibility without explicit s_project_members rows,
        # list active projects in the user's accountId.
        if not project_ids and role_name.casefold() == "admin" and account_id:
            try:
                acct_projects = self._all(
                    "SELECT s_p_id FROM s_project WHERE accountId = :account_id LIMIT 200",
                    {"account_id": int(account_id)},
                )
                project_ids = [str(row["s_p_id"]) for row in acct_projects]
            except (OperationalError, ProgrammingError, ValueError):
                pass

        # 3. Resolve read permissions from MySQL `permission` / `s_role_management` if granted.
        db_modules: list[str] = []
        if role_ids:
            db_modules = self._read_role_modules(role_ids)

        return {
            "user_id": str(uid),
            "username": str(user_row.get("username") or user_row.get("email") or uid),
            "password_hash": str(user_row.get("password") or ""),
            "role": role_name,
            "role_ids": role_ids,
            "account_id": account_id,
            "project_ids": project_ids,
            "db_modules": db_modules,
        }

    def _read_role_modules(self, role_ids: list[int]) -> list[str]:
        """Read enabled module/rule names for a user's MySQL role(s)."""
        from sqlalchemy.exc import OperationalError, ProgrammingError

        modules: list[str] = []
        for col in ("moduleName", "module", "model"):
            try:
                perm_rows = self._all(
                    f"SELECT {col} AS mod_name FROM permission "
                    "WHERE roleId IN :role_ids AND canRead = 1 LIMIT 200",
                    {"role_ids": role_ids},
                    expanding=("role_ids",),
                )
                for row in perm_rows:
                    mod = str(row.get("mod_name") or "").strip()
                    if mod:
                        modules.append(mod)
                if modules or perm_rows is not None:
                    return modules
            except (OperationalError, ProgrammingError):
                continue

        try:
            rule_rows = self._all(
                "SELECT rm2.moduleName, br.ruleName "
                "FROM s_role_management rmgmt "
                "JOIN s_basic_rules br ON br.s_br_id = rmgmt.ruleId "
                "LEFT JOIN s_rule_module rm2 ON rm2.s_rm_id = br.moduleId "
                "WHERE rmgmt.roleId IN :role_ids LIMIT 200",
                {"role_ids": role_ids},
                expanding=("role_ids",),
            )
            for row in rule_rows:
                mod = str(row.get("moduleName") or row.get("ruleName") or "").strip()
                if mod:
                    modules.append(mod)
        except (OperationalError, ProgrammingError):
            pass
        return modules
