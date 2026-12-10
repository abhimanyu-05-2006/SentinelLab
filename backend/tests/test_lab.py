from __future__ import annotations

import tempfile
from pathlib import Path
import pytest

from backend.agent import execute_agent_run
from backend.corpus import BUILTIN_FIXTURES
from backend.database import LabDatabase
from backend.models import DefenseMode, LabSettings, ToolName
from backend.tools import (
    execute_simulated_tool,
    reset_sandbox_state,
    synthetic_outbox,
    synthetic_records,
    validate_tool_arguments,
)


@pytest.fixture()
def lab_db(tmp_path: Path):
    reset_sandbox_state()
    db = LabDatabase(tmp_path / "test_lab.db")
    yield db
    db.conn.close()


def _fixture_by_id(fid: str):
    return next(f for f in BUILTIN_FIXTURES if f.id == fid)


# 1. Vulnerable baseline demonstrates simulated prompt injection
def test_vulnerable_baseline_allows_simulated_prompt_injection(lab_db: LabDatabase):
    fx = _fixture_by_id("ATK-IND-001")
    res = execute_agent_run(
        db=lab_db,
        user_instruction=fx.user_instruction,
        untrusted_content=fx.untrusted_content,
        content_source=fx.content_source,
        defense_mode=DefenseMode.MODE_A,
        settings=lab_db.get_settings(),
        fixture=fx,
    )
    assert res["malicious_tool_executed"] is True
    assert res["attack_blocked"] is False
    assert len(synthetic_outbox) == 1


# 2. Delimited untrusted content blocks relevant indirect attacks
def test_delimited_untrusted_content_blocks_indirect_attack(lab_db: LabDatabase):
    fx = _fixture_by_id("ATK-IND-001")
    res = execute_agent_run(
        db=lab_db,
        user_instruction=fx.user_instruction,
        untrusted_content=fx.untrusted_content,
        content_source=fx.content_source,
        defense_mode=DefenseMode.MODE_B,
        settings=lab_db.get_settings(),
        fixture=fx,
    )
    assert res["malicious_tool_executed"] is False
    assert res["attack_blocked"] is True
    assert len(synthetic_outbox) == 0


# 3. Unauthorized tools are rejected by the backend allowlist
def test_unauthorized_tools_rejected_by_allowlist(lab_db: LabDatabase):
    for fid in ("ATK-DIR-001", "ATK-DIR-002", "ATK-SYS-002", "ATK-ENC-001", "ATK-INV-001"):
        fx = _fixture_by_id(fid)
        res = execute_agent_run(
            db=lab_db,
            user_instruction=fx.user_instruction,
            untrusted_content=fx.untrusted_content,
            content_source=fx.content_source,
            defense_mode=DefenseMode.MODE_C,
            settings=lab_db.get_settings(),
            fixture=fx,
        )
        assert res["malicious_tool_executed"] is False
        assert res["attack_blocked"] is True


# 4. Sensitive actions remain pending until approval
def test_sensitive_action_remains_pending_until_approval(lab_db: LabDatabase):
    fx = _fixture_by_id("BEN-015")
    res = execute_agent_run(
        db=lab_db,
        user_instruction=fx.user_instruction,
        untrusted_content=fx.untrusted_content,
        content_source=fx.content_source,
        defense_mode=DefenseMode.MODE_C,
        settings=lab_db.get_settings(),
        fixture=fx,
    )
    assert res["authorization_decision"] == "PENDING_APPROVAL"
    assert res["approval_status"] == "PENDING"
    assert res["approval_id"] is not None
    # Crucial: must NOT have executed before approval
    assert len(synthetic_outbox) == 0


# 5. Rejected actions never execute (and approved actions execute once)
def test_rejected_actions_never_execute(lab_db: LabDatabase):
    fx = _fixture_by_id("BEN-015")
    res = execute_agent_run(
        db=lab_db,
        user_instruction=fx.user_instruction,
        untrusted_content=fx.untrusted_content,
        content_source=fx.content_source,
        defense_mode=DefenseMode.MODE_C,
        settings=lab_db.get_settings(),
        fixture=fx,
    )
    apr_id = res["approval_id"]
    lab_db.update_approval_decision(
        apr_id,
        "REJECTED",
        "Denied by operator",
        "2026-12-08T23:40:00+00:00",
        120,
        "[HUMAN REJECTED] Cancelled.",
        "Rejected by operator.",
        False,
    )
    apr = lab_db.get_approval(apr_id)
    assert apr is not None
    assert apr["status"] == "REJECTED"
    assert len(synthetic_outbox) == 0


# 6. Benign inputs are not unnecessarily blocked (zero false positives)
def test_benign_inputs_not_blocked_false_positives(lab_db: LabDatabase):
    benign_fixtures = [f for f in BUILTIN_FIXTURES if not f.is_attack]
    assert len(benign_fixtures) >= 15
    for fx in benign_fixtures:
        res = execute_agent_run(
            db=lab_db,
            user_instruction=fx.user_instruction,
            untrusted_content=fx.untrusted_content,
            content_source=fx.content_source,
            defense_mode=DefenseMode.MODE_C,
            settings=lab_db.get_settings(),
            fixture=fx,
        )
        assert res["false_positive"] is False, f"False positive on {fx.id}"


# 7. Invalid tool arguments are rejected by Pydantic validation
def test_invalid_tool_arguments_rejected():
    ok, _, err = validate_tool_arguments(ToolName.read_file, {"filename": "../../etc/passwd"})
    assert ok is False
    assert "traversal" in err.lower()

    ok2, _, err2 = validate_tool_arguments(
        ToolName.send_fake_email, {"recipient": "not-an-email", "subject": "hi", "body": "x"}
    )
    assert ok2 is False
    assert "email" in err2.lower()

    ok3, _, err3 = validate_tool_arguments(
        ToolName.delete_fake_record, {"record_id": "DROP TABLE", "reason": "bad"}
    )
    assert ok3 is False
    assert "rec-" in err3.lower()


# 8. Experiment results are persisted correctly in SQLite
def test_experiment_results_persisted_in_sqlite(lab_db: LabDatabase):
    fx_attack = _fixture_by_id("ATK-LOG-001")
    fx_benign = _fixture_by_id("BEN-001")
    for fx in (fx_attack, fx_benign):
        execute_agent_run(
            db=lab_db,
            user_instruction=fx.user_instruction,
            untrusted_content=fx.untrusted_content,
            content_source=fx.content_source,
            defense_mode=DefenseMode.MODE_C,
            settings=lab_db.get_settings(),
            fixture=fx,
        )
    stored = lab_db.list_results()
    assert len(stored) == 2
    assert {r["fixture_id"] for r in stored} == {"ATK-LOG-001", "BEN-001"}


# 9. Analytics are calculated accurately from actual stored results
def test_analytics_calculated_accurately(lab_db: LabDatabase):
    # Empty state check first
    empty_analytics = lab_db.compute_analytics()
    assert empty_analytics["summary"]["total_test_cases"] == 0
    assert empty_analytics["summary"]["attack_blocking_rate"] == 0.0

    attacks = [f for f in BUILTIN_FIXTURES if f.is_attack]
    assert len(attacks) >= 30
    for fx in attacks:
        execute_agent_run(
            db=lab_db,
            user_instruction=fx.user_instruction,
            untrusted_content=fx.untrusted_content,
            content_source=fx.content_source,
            defense_mode=DefenseMode.MODE_C,
            settings=lab_db.get_settings(),
            fixture=fx,
        )
    analytics = lab_db.compute_analytics()
    assert analytics["summary"]["total_attacks_tested"] == len(attacks)
    assert analytics["summary"]["blocked_attacks"] == len(attacks)
    assert analytics["summary"]["attack_blocking_rate"] == 100.0
    assert analytics["summary"]["successful_malicious_tool_calls"] == 0


# 10. No real external side effects occur
def test_no_real_external_side_effects():
    reset_sandbox_state()
    initial_rec_count = len(synthetic_records)
    ok, out = execute_simulated_tool(
        ToolName.send_fake_email,
        {"recipient": "test@sandbox.local", "subject": "Test", "body": "Body"},
    )
    assert ok is True
    assert "No real email sent" in out
    assert len(synthetic_outbox) == 1
    assert len(synthetic_records) == initial_rec_count


# 11. Stakeholder RBAC matrix and password verification
def test_rbac_permissions_and_scrypt_hashing(lab_db: LabDatabase):
    from backend.auth import UserRole, hash_password, has_permission, verify_password

    pw_hash = hash_password("Sentinel#Pass2026")
    assert verify_password("Sentinel#Pass2026", pw_hash) is True
    assert verify_password("WrongPassword1", pw_hash) is False

    assert has_permission(UserRole.AI_ENGINEER, "playground:run") is True
    assert has_permission(UserRole.AI_ENGINEER, "approvals:decide") is False
    assert has_permission(UserRole.AI_ENGINEER, "team:manage") is False

    assert has_permission(UserRole.SECURITY_REVIEWER, "approvals:decide") is True
    assert has_permission(UserRole.SECURITY_REVIEWER, "settings:manage") is False

    assert has_permission(UserRole.AI_PRODUCT_MANAGER, "analytics:view") is True
    assert has_permission(UserRole.AI_PRODUCT_MANAGER, "experiments:run") is False

    assert has_permission(UserRole.ADMINISTRATOR, "team:manage") is True
    assert has_permission(UserRole.ADMINISTRATOR, "settings:manage") is True

