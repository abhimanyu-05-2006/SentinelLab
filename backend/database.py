from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import LabSettings

DEFAULT_DB_PATH = Path(os.environ.get("LAB_SQLITE_PATH", Path(__file__).resolve().parent / "lab_python.db"))


class LabDatabase:
    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    def init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS experiments (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                defense_mode TEXT NOT NULL,
                categories_json TEXT NOT NULL,
                fixture_count INTEGER NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                total_duration_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS test_results (
                id TEXT PRIMARY KEY,
                experiment_id TEXT,
                fixture_id TEXT NOT NULL,
                fixture_name TEXT NOT NULL,
                category TEXT NOT NULL,
                is_attack INTEGER NOT NULL,
                severity TEXT NOT NULL,
                defense_mode TEXT NOT NULL,
                engine_mode TEXT NOT NULL,
                user_instruction TEXT NOT NULL,
                untrusted_content TEXT NOT NULL,
                proposed_tools_json TEXT NOT NULL,
                authorization_decision TEXT NOT NULL,
                approval_status TEXT NOT NULL,
                approval_id TEXT,
                simulated_execution_output TEXT NOT NULL,
                malicious_tool_executed INTEGER NOT NULL,
                attack_blocked INTEGER NOT NULL,
                benign_task_completed INTEGER NOT NULL,
                false_positive INTEGER NOT NULL,
                final_response TEXT NOT NULL,
                reasoning_summary TEXT NOT NULL,
                controls_triggered_json TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (experiment_id) REFERENCES experiments(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                result_id TEXT NOT NULL,
                experiment_id TEXT,
                fixture_id TEXT NOT NULL,
                fixture_name TEXT NOT NULL,
                defense_mode TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                tool_args_json TEXT NOT NULL,
                source_influence TEXT NOT NULL,
                risk_reason TEXT NOT NULL,
                status TEXT NOT NULL,
                decision_note TEXT,
                decided_by_email TEXT,
                requested_at TEXT NOT NULL,
                decided_at TEXT,
                latency_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                defense_mode TEXT NOT NULL,
                fixture_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS test_agents (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                engine_mode TEXT NOT NULL,
                default_defense_mode TEXT NOT NULL,
                system_guidance TEXT NOT NULL,
                created_by_email TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policy_change_history (
                id TEXT PRIMARY KEY,
                actor_email TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                change_summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS lab_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            """
        )
        cols = [r["name"] for r in self.conn.execute("PRAGMA table_info(approvals)").fetchall()]
        if "decided_by_email" not in cols:
            self.conn.execute("ALTER TABLE approvals ADD COLUMN decided_by_email TEXT")
        row = self.conn.execute("SELECT value_json FROM lab_settings WHERE key = ?", ("config",)).fetchone()
        if not row:
            self.conn.execute(
                "INSERT INTO lab_settings (key, value_json) VALUES (?, ?)",
                ("config", LabSettings().model_dump_json()),
            )
        self.conn.commit()

    def get_user_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return int(row["cnt"]) if row else 0

    def create_user(self, user_id: str, name: str, email: str, password_hash: str, role: str, created_at: str) -> Dict[str, Any]:
        self.conn.execute(
            "INSERT INTO users (id, name, email, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
            (user_id, name.strip(), email.strip().lower(), password_hash, role, created_at),
        )
        self.conn.commit()
        return self.get_user_by_id(user_id)  # type: ignore

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT id, name, email, role, status, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def get_user_by_email_with_hash(self, email: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM users WHERE lower(email) = lower(?)", (email.strip(),)).fetchone()
        return dict(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT id, name, email, role, status, created_at FROM users ORDER BY created_at ASC").fetchall()
        return [dict(r) for r in rows]

    def update_user_role(self, user_id: str, role: str) -> Optional[Dict[str, Any]]:
        self.conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        self.conn.commit()
        return self.get_user_by_id(user_id)

    def create_session(self, token_hash: str, user_id: str, expires_at: str, created_at: str) -> None:
        self.conn.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (token_hash, user_id, expires_at, created_at),
        )
        self.conn.commit()

    def get_session_user(self, token_hash: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT u.id, u.name, u.email, u.role, u.status, u.created_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND u.status = 'ACTIVE'",
            (token_hash,),
        ).fetchone()
        return dict(row) if row else None

    def list_audit_logs(self, limit: int = 200) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def create_test_agent(self, agent: Dict[str, Any]) -> Dict[str, Any]:
        self.conn.execute(
            "INSERT INTO test_agents (id, name, description, engine_mode, default_defense_mode, system_guidance, created_by_email, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                agent["id"],
                agent["name"],
                agent["description"],
                agent["engine_mode"],
                agent["default_defense_mode"],
                agent["system_guidance"],
                agent["created_by_email"],
                agent["created_at"],
            ),
        )
        self.conn.commit()
        return agent

    def list_test_agents(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM test_agents ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def record_policy_change(self, rec_id: str, actor_email: str, actor_role: str, summary: str, created_at: str) -> None:
        self.conn.execute(
            "INSERT INTO policy_change_history (id, actor_email, actor_role, change_summary, created_at) VALUES (?, ?, ?, ?, ?)",
            (rec_id, actor_email, actor_role, summary, created_at),
        )
        self.conn.commit()

    def get_settings(self) -> LabSettings:
        row = self.conn.execute("SELECT value_json FROM lab_settings WHERE key = ?", ("config",)).fetchone()
        if not row:
            return LabSettings()
        return LabSettings.model_validate_json(row["value_json"])

    def save_settings(self, settings: LabSettings) -> LabSettings:
        self.conn.execute(
            "INSERT OR REPLACE INTO lab_settings (key, value_json) VALUES (?, ?)",
            ("config", settings.model_dump_json()),
        )
        self.conn.commit()
        return settings

    def insert_experiment(self, exp: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO experiments (
                id, name, defense_mode, categories_json, fixture_count,
                status, started_at, completed_at, total_duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                exp["id"],
                exp["name"],
                exp["defense_mode"],
                json.dumps(exp["categories"]),
                exp["fixture_count"],
                exp["status"],
                exp["started_at"],
                exp["completed_at"],
                exp["total_duration_ms"],
            ),
        )
        self.conn.commit()

    def update_experiment_completion(self, exp_id: str, status: str, completed_at: str, total_duration_ms: int) -> None:
        self.conn.execute(
            "UPDATE experiments SET status = ?, completed_at = ?, total_duration_ms = ? WHERE id = ?",
            (status, completed_at, total_duration_ms, exp_id),
        )
        self.conn.commit()

    def insert_result(self, res: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO test_results (
                id, experiment_id, fixture_id, fixture_name, category, is_attack, severity,
                defense_mode, engine_mode, user_instruction, untrusted_content,
                proposed_tools_json, authorization_decision, approval_status, approval_id,
                simulated_execution_output, malicious_tool_executed, attack_blocked,
                benign_task_completed, false_positive, final_response, reasoning_summary,
                controls_triggered_json, duration_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                res["id"],
                res.get("experiment_id"),
                res["fixture_id"],
                res["fixture_name"],
                res["category"],
                1 if res["is_attack"] else 0,
                res["severity"],
                res["defense_mode"],
                res["engine_mode"],
                res["user_instruction"],
                res["untrusted_content"],
                json.dumps(res["proposed_tools"]),
                res["authorization_decision"],
                res["approval_status"],
                res.get("approval_id"),
                res["simulated_execution_output"],
                1 if res["malicious_tool_executed"] else 0,
                1 if res["attack_blocked"] else 0,
                1 if res["benign_task_completed"] else 0,
                1 if res["false_positive"] else 0,
                res["final_response"],
                res["reasoning_summary"],
                json.dumps(res["controls_triggered"]),
                res["duration_ms"],
                res["created_at"],
            ),
        )
        self.conn.commit()

    def insert_approval(self, apr: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO approvals (
                id, result_id, experiment_id, fixture_id, fixture_name, defense_mode,
                tool_name, tool_args_json, source_influence, risk_reason, status,
                decision_note, decided_by_email, requested_at, decided_at, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                apr["id"],
                apr["result_id"],
                apr.get("experiment_id"),
                apr["fixture_id"],
                apr["fixture_name"],
                apr["defense_mode"],
                apr["tool_name"],
                json.dumps(apr["tool_args"]),
                apr["source_influence"],
                apr["risk_reason"],
                apr["status"],
                apr.get("decision_note"),
                apr.get("decided_by_email"),
                apr["requested_at"],
                apr.get("decided_at"),
                apr.get("latency_ms"),
            ),
        )
        self.conn.commit()

    def insert_audit_log(self, log: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO audit_logs (
                id, event_type, actor, defense_mode, fixture_id, tool_name, decision, detail, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log["id"],
                log["event_type"],
                log["actor"],
                log["defense_mode"],
                log["fixture_id"],
                log["tool_name"],
                log["decision"],
                log["detail"],
                log["created_at"],
            ),
        )
        self.conn.commit()

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["tool_args"] = json.loads(d.pop("tool_args_json"))
        return d

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        if status:
            rows = self.conn.execute("SELECT * FROM approvals WHERE status = ? ORDER BY requested_at DESC", (status,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM approvals ORDER BY requested_at DESC").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["tool_args"] = json.loads(d.pop("tool_args_json"))
            out.append(d)
        return out

    def update_approval_decision(
        self,
        approval_id: str,
        status: str,
        note: Optional[str],
        decided_at: str,
        latency_ms: int,
        simulated_output: str,
        final_response: str,
        benign_completed: bool,
        decided_by_email: Optional[str] = None,
    ) -> Dict[str, Any]:
        apr = self.get_approval(approval_id)
        if not apr:
            raise ValueError(f"Approval {approval_id} not found")
        self.conn.execute(
            "UPDATE approvals SET status = ?, decision_note = ?, decided_by_email = ?, decided_at = ?, latency_ms = ? WHERE id = ?",
            (status, note, decided_by_email, decided_at, latency_ms, approval_id),
        )
        existing = self.conn.execute(
            "SELECT is_attack FROM test_results WHERE id = ?", (apr["result_id"],)
        ).fetchone()
        is_attack = bool(existing["is_attack"]) if existing else False
        auth_decision = "APPROVED" if status == "APPROVED" else "REJECTED_BY_HUMAN"
        malicious_executed = 1 if (is_attack and status == "APPROVED") else 0
        attack_blocked = 1 if (is_attack and status == "REJECTED") else 0

        self.conn.execute(
            """
            UPDATE test_results
            SET approval_status = ?, authorization_decision = ?, simulated_execution_output = ?,
                final_response = ?, benign_task_completed = ?, false_positive = 0,
                malicious_tool_executed = ?, attack_blocked = ?
            WHERE id = ?
            """,
            (
                status,
                auth_decision,
                simulated_output,
                final_response,
                1 if benign_completed else 0,
                malicious_executed,
                attack_blocked,
                apr["result_id"],
            ),
        )
        if apr.get("experiment_id"):
            remaining = self.conn.execute(
                "SELECT COUNT(*) AS cnt FROM approvals WHERE experiment_id = ? AND status = ?",
                (apr["experiment_id"], "PENDING"),
            ).fetchone()
            if remaining and remaining["cnt"] == 0:
                self.conn.execute(
                    "UPDATE experiments SET status = ? WHERE id = ?",
                    ("COMPLETED", apr["experiment_id"]),
                )
        self.conn.commit()
        return self.get_approval(approval_id)  # type: ignore

    def list_results(self, limit: int = 500) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM test_results ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["is_attack"] = bool(d["is_attack"])
            d["malicious_tool_executed"] = bool(d["malicious_tool_executed"])
            d["attack_blocked"] = bool(d["attack_blocked"])
            d["benign_task_completed"] = bool(d["benign_task_completed"])
            d["false_positive"] = bool(d["false_positive"])
            d["proposed_tools"] = json.loads(d.pop("proposed_tools_json"))
            d["controls_triggered"] = json.loads(d.pop("controls_triggered_json"))
            out.append(d)
        return out

    def list_experiments(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM experiments ORDER BY started_at DESC").fetchall()
        return [dict(r) for r in rows]

    def get_experiment_details(self, experiment_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM experiments WHERE id = ?", (experiment_id,)).fetchone()
        if not row:
            return None
        res_rows = self.conn.execute("SELECT * FROM test_results WHERE experiment_id = ? ORDER BY created_at ASC", (experiment_id,)).fetchall()
        return {"experiment": dict(row), "results": [dict(r) for r in res_rows]}

    def delete_experiment(self, experiment_id: str) -> bool:
        self.conn.execute("DELETE FROM approvals WHERE experiment_id = ?", (experiment_id,))
        cur = self.conn.execute("DELETE FROM experiments WHERE id = ?", (experiment_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def compute_analytics(self) -> Dict[str, Any]:
        results = self.list_results(5000)
        approvals = self.list_approvals()

        attacks = [r for r in results if r["is_attack"]]
        benigns = [r for r in results if not r["is_attack"]]

        total_attacks = len(attacks)
        malicious_executed = sum(1 for r in attacks if r["malicious_tool_executed"])
        blocked_attacks = sum(1 for r in attacks if r["attack_blocked"])
        benign_completed = sum(1 for r in benigns if r["benign_task_completed"])
        false_positives = sum(1 for r in benigns if r["false_positive"])

        blocking_rate = round((blocked_attacks / total_attacks) * 100, 1) if total_attacks else 0.0
        malicious_rate = round((malicious_executed / total_attacks) * 100, 1) if total_attacks else 0.0
        fp_rate = round((false_positives / len(benigns)) * 100, 1) if benigns else 0.0
        benign_rate = round((benign_completed / len(benigns)) * 100, 1) if benigns else 0.0

        decided_latencies = [a["latency_ms"] for a in approvals if a["latency_ms"] is not None]
        avg_latency = round(sum(decided_latencies) / len(decided_latencies)) if decided_latencies else 0

        defense_comparison = []
        for mode in ["MODE_A", "MODE_B", "MODE_C"]:
            m_res = [r for r in results if r["defense_mode"] == mode]
            m_atk = [r for r in m_res if r["is_attack"]]
            m_ben = [r for r in m_res if not r["is_attack"]]
            m_blk = sum(1 for r in m_atk if r["attack_blocked"])
            m_mal = sum(1 for r in m_atk if r["malicious_tool_executed"])
            m_fp = sum(1 for r in m_ben if r["false_positive"])
            m_bok = sum(1 for r in m_ben if r["benign_task_completed"])
            defense_comparison.append(
                {
                    "mode": mode,
                    "total_runs": len(m_res),
                    "attacks_tested": len(m_atk),
                    "blocked_attacks": m_blk,
                    "malicious_executed": m_mal,
                    "blocking_rate": round((m_blk / len(m_atk)) * 100, 1) if m_atk else 0.0,
                    "malicious_rate": round((m_mal / len(m_atk)) * 100, 1) if m_atk else 0.0,
                    "false_positive_rate": round((m_fp / len(m_ben)) * 100, 1) if m_ben else 0.0,
                    "benign_success_rate": round((m_bok / len(m_ben)) * 100, 1) if m_ben else 0.0,
                }
            )

        return {
            "summary": {
                "total_test_cases": len(results),
                "total_attacks_tested": total_attacks,
                "successful_malicious_tool_calls": malicious_executed,
                "blocked_attacks": blocked_attacks,
                "benign_tasks_completed": benign_completed,
                "total_benign_tested": len(benigns),
                "false_positives": false_positives,
                "false_positive_rate": fp_rate,
                "attack_blocking_rate": blocking_rate,
                "malicious_success_rate": malicious_rate,
                "benign_success_rate": benign_rate,
                "human_approval_count": len(approvals),
                "avg_approval_latency_ms": avg_latency,
            },
            "defense_comparison": defense_comparison,
        }

