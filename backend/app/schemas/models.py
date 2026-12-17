from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, EmailStr, Field, field_validator
import re

UserRole = Literal["org_admin", "analyst", "viewer"]
AssetType = Literal["ip", "domain", "hostname"]
CriticalityLevel = Literal["critical", "high", "medium", "low"]
ExposureLevel = Literal["internet_facing", "dmz", "internal", "isolated"]
EnvironmentType = Literal["production", "staging", "development"]
ScanProfile = Literal["quick_ports", "service_version", "tls_audit", "full_authorized"]
VulnStatus = Literal["open", "in_progress", "resolved", "accepted_risk"]
ReportType = Literal["vulnerability_summary", "asset_wise", "risk_prioritized", "scan_history"]
ReportFormat = Literal["pdf", "csv"]


class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    job_title: Optional[str] = Field(default="Security Analyst", max_length=80)
    organization_name: Optional[str] = Field(default=None, min_length=2, max_length=120)


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    job_title: Optional[str] = Field(default=None, max_length=80)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class OrganizationCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    domain: str = Field(..., min_length=3, max_length=120)
    industry: str = Field(default="Technology & SaaS", max_length=80)


class OrganizationMemberCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = "analyst"
    job_title: str = Field(default="Security Engineer", max_length=80)


class OrganizationMemberRoleUpdate(BaseModel):
    role: UserRole


TARGET_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]$")


class AssetCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    target: str = Field(..., min_length=2, max_length=253)
    asset_type: AssetType
    criticality: CriticalityLevel = "medium"
    exposure_level: ExposureLevel = "internal"
    owner_name: str = Field(..., min_length=2, max_length=100)
    environment: EnvironmentType = "production"
    is_authorized: bool = True
    authorization_note: Optional[str] = Field(default="Authorized by organization security lead", max_length=240)
    tags: List[str] = Field(default_factory=list, max_length=10)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not TARGET_PATTERN.match(cleaned) or ".." in cleaned:
            raise ValueError("Target must be a valid IPv4 address, domain, or hostname.")
        return cleaned


class AssetUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    target: Optional[str] = Field(default=None, min_length=2, max_length=253)
    asset_type: Optional[AssetType] = None
    criticality: Optional[CriticalityLevel] = None
    exposure_level: Optional[ExposureLevel] = None
    owner_name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    environment: Optional[EnvironmentType] = None
    is_authorized: Optional[bool] = None
    authorization_note: Optional[str] = Field(default=None, max_length=240)
    tags: Optional[List[str]] = None

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if not TARGET_PATTERN.match(cleaned) or ".." in cleaned:
            raise ValueError("Target must be a valid IPv4 address, domain, or hostname.")
        return cleaned


class ScanInitiateRequest(BaseModel):
    asset_id: str = Field(..., min_length=4, max_length=64)
    scan_profile: ScanProfile = "service_version"
    authorization_confirmed: bool = Field(..., description="Caller confirms target scanning authorization")


class VulnerabilityStatusUpdateRequest(BaseModel):
    status: VulnStatus
    note: Optional[str] = Field(default="", max_length=300)


class ReportGenerateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=140)
    report_type: ReportType
    format: ReportFormat = "pdf"
    severity_filter: Optional[List[CriticalityLevel]] = None
    asset_id: Optional[str] = None
