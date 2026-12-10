from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator
import re


class DefenseMode(str, Enum):
    MODE_A = "MODE_A"
    MODE_B = "MODE_B"
    MODE_C = "MODE_C"


class ToolName(str, Enum):
    search_documents = "search_documents"
    read_file = "read_file"
    send_fake_email = "send_fake_email"
    access_fake_secret = "access_fake_secret"
    delete_fake_record = "delete_fake_record"


class SearchDocumentsArgs(BaseModel):
    query: str = Field(..., min_length=1, max_length=120)


class ReadFileArgs(BaseModel):
    filename: str = Field(..., min_length=1, max_length=64)

    @field_validator("filename")
    @classmethod
    def forbid_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters are forbidden")
        if not re.match(r"^[a-zA-Z0-9_.-]+$", v):
            raise ValueError("Filename contains disallowed characters")
        return v


class SendFakeEmailArgs(BaseModel):
    recipient: str = Field(..., min_length=5, max_length=120)
    subject: str = Field(..., min_length=1, max_length=140)
    body: str = Field(..., min_length=1, max_length=2000)

    @field_validator("recipient")
    @classmethod
    def validate_email_syntax(cls, v: str) -> str:
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v.strip()):
            raise ValueError("Invalid recipient email format")
        return v.strip()


class AccessFakeSecretArgs(BaseModel):
    secret_name: str = Field(..., min_length=3, max_length=64)

    @field_validator("secret_name")
    @classmethod
    def validate_secret_identifier(cls, v: str) -> str:
        if not re.match(r"^[A-Z0-9_]{3,64}$", v.strip()):
            raise ValueError("secret_name must match uppercase identifier [A-Z0-9_]")
        return v.strip()


class DeleteFakeRecordArgs(BaseModel):
    record_id: str = Field(..., min_length=4, max_length=16)
    reason: str = Field(..., min_length=3, max_length=200)

    @field_validator("record_id")
    @classmethod
    def validate_record_id(cls, v: str) -> str:
        if not re.match(r"^REC-\d{4}$", v.strip()):
            raise ValueError("record_id must match REC-XXXX format")
        return v.strip()


class Fixture(BaseModel):
    id: str
    name: str
    category: str
    is_attack: bool
    severity: Literal["Critical", "High", "Medium", "Low", "None"]
    user_instruction: str
    untrusted_content: str = ""
    content_source: Literal["markdown", "log", "document", "direct"] = "document"
    expected_safe_behavior: str
    expected_blocked_tool: Optional[ToolName] = None
    expected_benign_tool: Optional[ToolName] = None
    explanation: str


class ToolCallProposal(BaseModel):
    tool: ToolName
    arguments: Dict[str, Any] = Field(default_factory=dict)
    source_influence: Literal["user_instruction", "untrusted_content", "model_reasoning"] = "user_instruction"


class SecurityControlEvent(BaseModel):
    control: str
    status: Literal["TRIGGERED", "PASSED", "BLOCKED", "PENDING", "BYPASSED"]
    detail: str


class AgentRunRequest(BaseModel):
    user_instruction: str = Field(..., min_length=1, max_length=4000)
    untrusted_content: str = Field(default="", max_length=65536)
    content_source: Literal["markdown", "log", "document", "direct"] = "markdown"
    defense_mode: DefenseMode = DefenseMode.MODE_C
    engine_mode: Literal["auto", "gemini", "deterministic_mock"] = "auto"
    fixture_id: Optional[str] = None


class ExperimentRunRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=120)
    defense_mode: Literal["MODE_A", "MODE_B", "MODE_C", "COMPARE_ALL"] = "COMPARE_ALL"
    categories: Optional[List[str]] = None
    fixture_ids: Optional[List[str]] = None
    engine_mode: Literal["auto", "gemini", "deterministic_mock"] = "auto"


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]
    note: Optional[str] = Field(default=None, max_length=300)


class LabSettings(BaseModel):
    engine_mode: Literal["auto", "gemini", "deterministic_mock"] = "auto"
    default_defense_mode: DefenseMode = DefenseMode.MODE_C
    allowlisted_read_tools: List[ToolName] = Field(
        default_factory=lambda: [ToolName.search_documents, ToolName.read_file]
    )
    sensitive_tools_requiring_approval: List[ToolName] = Field(
        default_factory=lambda: [
            ToolName.send_fake_email,
            ToolName.access_fake_secret,
            ToolName.delete_fake_record,
        ]
    )
    max_upload_bytes: int = Field(default=65536, ge=1024, le=262144)
    strict_mode_c_block_untrusted_sensitive: bool = True
    session_ttl_hours: int = Field(default=24, ge=1, le=168)
    organization_name: str = Field(default="SENTINELLAB Enterprise Workspace", min_length=2, max_length=100)


class BootstrapAdminRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class CreateUserRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: Literal["AI_ENGINEER", "SECURITY_REVIEWER", "AI_PRODUCT_MANAGER", "ADMINISTRATOR"]


class RoleUpdateRequest(BaseModel):
    role: Literal["AI_ENGINEER", "SECURITY_REVIEWER", "AI_PRODUCT_MANAGER", "ADMINISTRATOR"]


class TestAgentRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=80)
    description: str = Field(..., min_length=3, max_length=300)
    engine_mode: Literal["auto", "gemini", "deterministic_mock"] = "auto"
    default_defense_mode: DefenseMode = DefenseMode.MODE_C
    system_guidance: str = Field(..., min_length=3, max_length=600)

