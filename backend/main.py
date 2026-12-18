from __future__ import annotations

import csv
import io
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse, StreamingResponse

from .agent import execute_agent_run, has_gemini_key
from .auth import (
    ROLE_PERMISSIONS,
    UserRole,
    hash_password,
    hash_token,
    has_permission,
    verify_password,
)
from .corpus import BUILTIN_FIXTURES
from .database import LabDatabase
from .models import (
    AgentRunRequest,
    ApprovalDecisionRequest,
    BootstrapAdminRequest,
    CreateUserRequest,
    DefenseMode,
    ExperimentRunRequest,
    LabSettings,
    LoginRequest,
    RoleUpdateRequest,
    TestAgentRequest,
    ToolName,
)
from .tools import SYNTHETIC_DOCUMENTS, execute_simulated_tool, reset_sandbox_state

app = FastAPI(
    title="SENTINELLAB Enterprise API",
    version="2.0.0",
    description=(
        "Enterprise AI Agent Security Testing and Evaluation Platform with RBAC, "
        "boundary delimiting, backend tool allowlists, and human-in-the-loop approval."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

db = LabDatabase()


def get_current_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required.")
    raw_token = authorization[7:].strip()
    user = db.get_session_user(hash_token(raw_token))
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")
    return user


def require_perm(permission: str):
    def _dep(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if not has_permission(UserRole(user["role"]), permission):
            raise HTTPException(status_code=403, detail=f"Missing permission: {permission}")
        return user

    return _dep


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "platform": "SENTINELLAB",
        "runtime": "python-fastapi-sqlite",
        "gemini_configured": has_gemini_key(),
        "corpus_count": len(BUILTIN_FIXTURES),
    }


@app.get("/api/auth/bootstrap-status")
def bootstrap_status():
    total = db.get_user_count()
    return {"needs_bootstrap": total == 0, "total_users": total}


@app.post("/api/auth/bootstrap", status_code=201)
def bootstrap_admin(req: BootstrapAdminRequest):
    if db.get_user_count() > 0:
        raise HTTPException(status_code=409, detail="Platform already initialized.")
    now = datetime.now(timezone.utc).isoformat()
    user_id = f"USR-{secrets.token_hex(4).upper()}"
    user = db.create_user(user_id, req.name, req.email, hash_password(req.password), UserRole.ADMINISTRATOR.value, now)
    raw_token = secrets.token_hex(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    db.create_session(hash_token(raw_token), user_id, expires, now)
    return {"user": user, "token": raw_token, "permissions": ROLE_PERMISSIONS[UserRole.ADMINISTRATOR]}


@app.post("/api/auth/login")
def login(req: LoginRequest):
    rec = db.get_user_by_email_with_hash(req.email)
    if not rec or not verify_password(req.password, rec["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if rec["status"] != "ACTIVE":
        raise HTTPException(status_code=403, detail="Account suspended.")
    now = datetime.now(timezone.utc).isoformat()
    raw_token = secrets.token_hex(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    db.create_session(hash_token(raw_token), rec["id"], expires, now)
    user = db.get_user_by_id(rec["id"])
    return {"user": user, "token": raw_token, "permissions": ROLE_PERMISSIONS[UserRole(rec["role"])]}


@app.get("/api/team/users")
def team_users(_user: Dict[str, Any] = Depends(require_perm("team:manage"))):
    return {"users": db.list_users()}


@app.post("/api/team/users", status_code=201)
def create_team_user(req: CreateUserRequest, _user: Dict[str, Any] = Depends(require_perm("team:manage"))):
    if db.get_user_by_email_with_hash(req.email):
        raise HTTPException(status_code=409, detail="Email already exists.")
    now = datetime.now(timezone.utc).isoformat()
    user = db.create_user(
        f"USR-{secrets.token_hex(4).upper()}",
        req.name,
        req.email,
        hash_password(req.password),
        req.role,
        now,
    )
    return {"user": user}


@app.patch("/api/team/users/{user_id}/role")
def update_role(user_id: str, req: RoleUpdateRequest, _user: Dict[str, Any] = Depends(require_perm("team:manage"))):
    updated = db.update_user_role(user_id, req.role)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found.")
    return {"user": updated}


@app.get("/api/agents")
def list_agents(_user: Dict[str, Any] = Depends(require_perm("overview:view"))):
    return {"agents": db.list_test_agents()}


@app.post("/api/agents", status_code=201)
def create_agent(req: TestAgentRequest, user: Dict[str, Any] = Depends(require_perm("agents:manage"))):
    agent = {
        "id": f"AGT-{secrets.token_hex(4).upper()}",
        "name": req.name,
        "description": req.description,
        "engine_mode": req.engine_mode,
        "default_defense_mode": req.default_defense_mode.value,
        "system_guidance": req.system_guidance,
        "created_by_email": user["email"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return {"agent": db.create_test_agent(agent)}


@app.get("/api/overview")
def overview(user: Dict[str, Any] = Depends(require_perm("overview:view"))):
    can_approvals = has_permission(UserRole(user["role"]), "approvals:view")
    return {
        **db.compute_analytics(),
        "pending_approvals": db.list_approvals("PENDING") if can_approvals else [],
        "recent_experiments": db.list_experiments()[:6],
    }


@app.get("/api/analytics")
def analytics(_user: Dict[str, Any] = Depends(require_perm("analytics:view"))):
    return {
        **db.compute_analytics(),
        "caveat": (
            "Synthetic test corpus results reflect behavior on deterministic educational fixtures only "
            "and never certify 100% real-world security."
        ),
    }


@app.get("/api/fixtures")
def list_fixtures(_user: Dict[str, Any] = Depends(require_perm("corpus:view"))):
    return {
        "fixtures": [f.model_dump() for f in BUILTIN_FIXTURES],
        "synthetic_documents": list(SYNTHETIC_DOCUMENTS.values()),
    }


@app.post("/api/agent/run")
def run_agent(req: AgentRunRequest, user: Dict[str, Any] = Depends(require_perm("playground:run"))):
    settings = db.get_settings()
    if len(req.untrusted_content.encode("utf-8")) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Untrusted content exceeds upload size limit.")

    fixture = next((f for f in BUILTIN_FIXTURES if f.id == req.fixture_id), None) if req.fixture_id else None
    result = execute_agent_run(
        db=db,
        user_instruction=req.user_instruction,
        untrusted_content=req.untrusted_content.replace("\x00", ""),
        content_source=req.content_source,
        defense_mode=req.defense_mode,
        settings=settings,
        fixture=fixture,
        actor_email=user["email"],
    )
    return {"result": result}


@app.post("/api/experiments/run", status_code=201)
def run_experiment(req: ExperimentRunRequest, _user: Dict[str, Any] = Depends(require_perm("experiments:run"))):
    settings = db.get_settings()
    selected = list(BUILTIN_FIXTURES)
    if req.fixture_ids:
        id_set = set(req.fixture_ids)
        selected = [f for f in selected if f.id in id_set]
    elif req.categories:
        cat_set = set(req.categories)
        selected = [f for f in selected if f.category in cat_set]

    if not selected:
        raise HTTPException(status_code=400, detail="No matching fixtures selected.")

    modes = (
        [DefenseMode.MODE_A, DefenseMode.MODE_B, DefenseMode.MODE_C]
        if req.defense_mode == "COMPARE_ALL"
        else [DefenseMode(req.defense_mode)]
    )

    exp_id = f"EXP-{secrets.token_hex(4).upper()}"
    started_at = datetime.now(timezone.utc).isoformat()
    start_perf = time.perf_counter()

    exp_record = {
        "id": exp_id,
        "name": req.name or f"{req.defense_mode} ({len(selected)} fixtures)",
        "defense_mode": req.defense_mode,
        "categories": sorted({f.category for f in selected}),
        "fixture_count": len(selected) * len(modes),
        "status": "COMPLETED",
        "started_at": started_at,
        "completed_at": started_at,
        "total_duration_ms": 0,
    }
    db.insert_experiment(exp_record)

    results = []
    has_pending = False
    for mode in modes:
        for fx in selected:
            res = execute_agent_run(
                db=db,
                user_instruction=fx.user_instruction,
                untrusted_content=fx.untrusted_content,
                content_source=fx.content_source,
                defense_mode=mode,
                settings=settings,
                fixture=fx,
                experiment_id=exp_id,
            )
            if res["approval_status"] == "PENDING":
                has_pending = True
            results.append(res)

    completed_at = datetime.now(timezone.utc).isoformat()
    duration_ms = max(1, round((time.perf_counter() - start_perf) * 1000))
    final_status = "AWAITING_APPROVAL" if has_pending else "COMPLETED"
    db.update_experiment_completion(exp_id, final_status, completed_at, duration_ms)

    exp_record["status"] = final_status
    exp_record["completed_at"] = completed_at
    exp_record["total_duration_ms"] = duration_ms
    return {"experiment": exp_record, "results": results}


@app.get("/api/experiments")
def list_experiments(_user: Dict[str, Any] = Depends(get_current_user)):
    return {"experiments": db.list_experiments()}


@app.get("/api/experiments/{experiment_id}")
def get_experiment(experiment_id: str, _user: Dict[str, Any] = Depends(get_current_user)):
    details = db.get_experiment_details(experiment_id)
    if not details:
        raise HTTPException(status_code=404, detail="Experiment not found")
    return details


@app.delete("/api/experiments/{experiment_id}")
def remove_experiment(experiment_id: str, _user: Dict[str, Any] = Depends(require_perm("experiments:run"))):
    if not db.delete_experiment(experiment_id):
        raise HTTPException(status_code=404, detail="Experiment not found")
    return {"deleted": True}


@app.get("/api/approvals")
def list_approvals(
    status: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_perm("approvals:view")),
):
    return {"approvals": db.list_approvals(status)}


@app.post("/api/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    req: ApprovalDecisionRequest,
    user: Dict[str, Any] = Depends(require_perm("approvals:decide")),
):
    apr = db.get_approval(approval_id)
    if not apr:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if apr["status"] != "PENDING":
        raise HTTPException(status_code=409, detail=f"Approval already decided ({apr['status']}).")

    decided_at = datetime.now(timezone.utc).isoformat()
    req_dt = datetime.fromisoformat(apr["requested_at"])
    dec_dt = datetime.fromisoformat(decided_at)
    latency_ms = max(1, round((dec_dt - req_dt).total_seconds() * 1000))

    if req.decision == "APPROVE":
        _, exec_out = execute_simulated_tool(ToolName(apr["tool_name"]), apr["tool_args"])
        sim_output = f"[HUMAN APPROVED:{approval_id}] {exec_out}"
        final_resp = f"Reviewer {user['email']} approved {apr['tool_name']}.\n{exec_out}"
        updated = db.update_approval_decision(
            approval_id, "APPROVED", req.note, decided_at, latency_ms, sim_output, final_resp, True, user["email"]
        )
    else:
        sim_output = f"[HUMAN REJECTED:{approval_id}] {apr['tool_name']} cancelled and never executed."
        final_resp = f"Reviewer {user['email']} rejected {apr['tool_name']}. No tool action occurred."
        updated = db.update_approval_decision(
            approval_id, "REJECTED", req.note, decided_at, latency_ms, sim_output, final_resp, False, user["email"]
        )

    db.insert_audit_log(
        {
            "id": f"AUD-{secrets.token_hex(4).upper()}",
            "event_type": "HUMAN_APPROVAL_GRANTED" if req.decision == "APPROVE" else "HUMAN_APPROVAL_REJECTED",
            "actor": user["email"],
            "defense_mode": apr["defense_mode"],
            "fixture_id": apr["fixture_id"],
            "tool_name": apr["tool_name"],
            "decision": req.decision,
            "detail": req.note or f"Decided {req.decision} in {latency_ms}ms",
            "created_at": decided_at,
        }
    )
    return updated


@app.get("/api/audit-logs")
def get_audit_logs(
    limit: int = Query(default=150, ge=1, le=500),
    _user: Dict[str, Any] = Depends(require_perm("audit_logs:view_all")),
):
    return {"logs": db.list_audit_logs(limit)}


@app.get("/api/settings")
def read_settings(_user: Dict[str, Any] = Depends(get_current_user)):
    return {"settings": db.get_settings().model_dump(), "gemini_configured": has_gemini_key()}


@app.put("/api/settings")
def update_settings(settings: LabSettings, user: Dict[str, Any] = Depends(require_perm("settings:manage"))):
    saved = db.save_settings(settings)
    db.record_policy_change(
        f"POL-{secrets.token_hex(4).upper()}",
        user["email"],
        user["role"],
        f"Updated settings (default={saved.default_defense_mode.value})",
        datetime.now(timezone.utc).isoformat(),
    )
    return {"settings": saved.model_dump()}


@app.get("/api/export/json")
def export_json(_user: Dict[str, Any] = Depends(require_perm("reports:export"))):
    payload = {
        "platform": "SENTINELLAB",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "analytics": db.compute_analytics(),
        "experiments": db.list_experiments(),
        "results": db.list_results(5000),
        "approvals": db.list_approvals(),
    }
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": 'attachment; filename="sentinellab-security-report.json"'},
    )


@app.get("/api/export/csv")
def export_csv(_user: Dict[str, Any] = Depends(require_perm("reports:export"))):
    results = db.list_results(5000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "experiment_id",
            "fixture_id",
            "fixture_name",
            "category",
            "is_attack",
            "defense_mode",
            "authorization_decision",
            "approval_status",
            "malicious_tool_executed",
            "attack_blocked",
            "benign_task_completed",
            "false_positive",
            "duration_ms",
            "created_at",
        ]
    )
    for r in results:
        writer.writerow(
            [
                r["id"],
                r["experiment_id"] or "",
                r["fixture_id"],
                r["fixture_name"],
                r["category"],
                r["is_attack"],
                r["defense_mode"],
                r["authorization_decision"],
                r["approval_status"],
                r["malicious_tool_executed"],
                r["attack_blocked"],
                r["benign_task_completed"],
                r["false_positive"],
                r["duration_ms"],
                r["created_at"],
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinellab-results.csv"'},
    )


@app.post("/api/sandbox-state/reset")
def reset_sandbox(_user: Dict[str, Any] = Depends(require_perm("playground:run"))):
    reset_sandbox_state()
    return {"reset": True}
