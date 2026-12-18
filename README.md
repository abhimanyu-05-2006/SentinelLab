# SENTINELLAB — Secure Every AI Agent

**SENTINELLAB** is an enterprise-grade AI Agent Security Testing and Evaluation Platform designed to evaluate prompt injection resilience, enforce deterministic backend tool allowlists, govern sensitive tool executions with human approvals, and provide stakeholder-scoped reporting.

> **Educational Sandbox Notice:** All tools, synthetic documents, records, and decoy credentials in SENTINELLAB are strictly isolated and synthetic. No real emails are sent, no real secrets are accessed, and no external shell or network actions are executed.

---

## Architecture Overview

1. **Hosted Enterprise Web Platform (`server.ts`, `server/`, `src/`):**
   - **Frontend:** React 19, TypeScript, Tailwind CSS, Recharts, Lucide icons, custom inline SVG SENTINELLAB branding (`src/`).
   - **Backend:** Express REST API (`server.ts`), SQLite persistence (`better-sqlite3` -> `lab.db`), Zod parameter validation, `scrypt` password hashing, HMAC-SHA256 session tokens, CSRF verification, auth rate limiting, and `@google/genai` (`gemini-4-hydrogen`) with deterministic sandbox mode when `GEMINI_API_KEY` is unavailable.
2. **Standalone Python FastAPI Backend (`backend/`):**
   - **API:** FastAPI + OpenAPI/Swagger UI (`/docs`), Pydantic v2 validation, SQLite (`backend/lab_python.db`), RBAC (`backend/auth.py`), and Pytest suite (`backend/tests/test_lab.py`).

---

## Stakeholder Role-Based Access Control (RBAC)

| Role | Allowed Capabilities | Explicitly Denied |
| :--- | :--- | :--- |
| **AI Engineer** | Overview (own metrics), Agent Playground, Configure Test Agents, Run Experiments, Manage Custom Fixtures, Own Results & Audit Logs, Export Own Reports | Approving/Rejecting human approval gates, modifying global defense policies, Team & Access management, global settings |
| **Security Reviewer** | Organization Overview, Attack Corpus (read-only), Defense Policy Inspection, Approve/Reject Pending Human Approvals, Organization Analytics & Audit Logs, Export Reports | Running Playground agents, mutating corpus fixtures, changing global defense configurations, Team management |
| **AI Product Manager** | Organization Overview, Experiment History (read-only), Corpus & Defenses (read-only), Organization Analytics & Executive Reports Export | Running agents/experiments, editing fixtures, approving tool gates, Audit Logs, Team & Settings administration |
| **Administrator** | Full workspace governance: Team & Access (create/invite/role/suspend/reset tokens), Security Policy & Allowlist configuration, System Health diagnostics, History management, plus all evaluation & approval rights | Cannot suspend their own active admin session or demote the last active Administrator |

---

## Security Defenses Evaluated

| Mode | Name | Untrusted Delimiting | Backend Tool Allowlist & Schema Validation | Human Approval Gate |
| :--- | :--- | :--- | :--- | :--- |
| **Mode A** | No Defense (Baseline) | Disabled (raw concatenation) | Disabled | Disabled |
| **Mode B** | Partial Defense | Static `<UNTRUSTED_DATA>` tags + basic pattern check | Not enforced on direct prompts | Disabled |
| **Mode C** | Full Defense-in-Depth | Per-request cryptographic nonce boundaries + Unicode invisible/homoglyph normalization | Independently enforced in backend code; LLM cannot override | Mandatory Approve / Reject gate for sensitive simulated tools |

---

## Local Development

### 1. Hosted Full-Stack App (Node.js + Express + Vite + SQLite)

```bash
cp .env.example .env
# Optional: set GEMINI_API_KEY, SENTINELLAB_ADMIN_EMAIL, SENTINELLAB_ADMIN_PASSWORD in .env
npm install
npm run dev
```

Open `http://localhost:3000`. If no users exist yet and `SENTINELLAB_ADMIN_PASSWORD` is unset, SENTINELLAB displays the First-Run Administrator Setup flow on the login screen.

### 2. Standalone Python FastAPI Backend & Pytest Suite

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

# Run automated tests (includes 11 unit + RBAC tests)
pytest -v backend/tests/test_lab.py

# Start FastAPI server with Swagger UI at /docs
uvicorn backend.main:app --reload --port 8000
```

---

## Production Build & Deployment (Vercel & Self-Hosted)

```bash
npm run build
NODE_ENV=production npm start
```

### Vercel Environment Variables
When deploying SentinelLab on Vercel, configure:
- `SENTINELLAB_SESSION_SECRET`: 16+ character random string (required so sessions remain valid across serverless invocations).
- `SENTINELLAB_CREDENTIAL_KEY`: 32+ character random secret for encrypted external agent credentials.
- `GEMINI_API_KEY`: Optional Gemini API key (falls back to deterministic sandbox reasoning if omitted).

### Tests
```bash
# Hosted Express + External Agent unit & API tests
npx tsx --test server/external.test.ts

# Python FastAPI test suite (requires pip install -r backend/requirements.txt)
pytest -v backend/tests/test_lab.py
```

