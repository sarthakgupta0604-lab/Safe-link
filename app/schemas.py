"""Pydantic schemas for SafeLink Phase 1 (request/response models)."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskFlag(BaseModel):
    code: str = Field(description="Stable machine-readable identifier, e.g. LOOKALIKE_HANDLE.")
    severity: Severity
    message: str = Field(description="Plain-English explanation for the end user.")
    points: int = Field(ge=0, le=100, description="Points this flag adds to the 0-100 risk score.")


class RiskAssessment(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    verdict: str
    flags: list[RiskFlag]


class Triage(BaseModel):
    """Phase 3: plain-English scam triage. Additive - it never changes ``risk``."""

    scam_category: str = Field(description="Short classification, e.g. 'Fake Payment / UPI Collect Trap'.")
    risk_level: RiskLevel = Field(description="Level used for the guidance (never lower than the scan's risk level).")
    plain_summary: str = Field(description="One or two jargon-free sentences.")
    potential_risks: list[str] = Field(description="Concrete consequences if the user goes ahead.")
    recommended_actions: list[str] = Field(description="Calm, practical next steps.")
    source: Literal["rules", "ai"] = Field("rules", description="'ai' only when the optional AI refinement succeeded.")


# --------------------------------------------------------------------------
# URL scanning
# --------------------------------------------------------------------------
class UrlScanRequest(BaseModel):
    # Strict input: unknown fields are rejected and "yes"/1 are NOT accepted as booleans.
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    url: str = Field(
        min_length=3,
        max_length=2048,
        examples=["https://bit.ly/3xample"],
        description="Link to analyse. A missing scheme is treated as https://.",
    )
    expand: bool = Field(True, description="Follow redirects / expand short links (SSRF-guarded).")
    check_whois: bool = Field(True, description="Look up the domain's registration date via WHOIS.")
    check_ssl: bool = Field(True, description="Inspect the site's TLS certificate (https links only).")


class RedirectHop(BaseModel):
    url: str
    status_code: Optional[int] = None
    note: Optional[str] = None


class DomainInfo(BaseModel):
    host: str
    registered_domain: Optional[str] = None
    is_ip_address: bool = False
    is_known_shortener: bool = False
    created_on: Optional[datetime] = None
    age_days: Optional[int] = None
    registrar: Optional[str] = None
    whois_error: Optional[str] = None


class SslInfo(BaseModel):
    checked: bool = True
    connected: Optional[bool] = None
    valid: Optional[bool] = Field(None, description="True only if the chain, hostname and dates all verify.")
    error: Optional[str] = None
    tls_version: Optional[str] = None
    subject_common_name: Optional[str] = None
    issuer: Optional[str] = None
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    days_remaining: Optional[int] = None
    self_signed: Optional[bool] = None
    hostname_matches: Optional[bool] = None
    san_names: list[str] = Field(default_factory=list)


class UrlScanResponse(BaseModel):
    input_url: str
    normalized_url: str
    final_url: str
    was_expanded: bool
    redirect_chain: list[RedirectHop]
    domain: Optional[DomainInfo] = None
    ssl: Optional[SslInfo] = None
    risk: RiskAssessment
    scanned_at: datetime
    triage: Optional[Triage] = None


# --------------------------------------------------------------------------
# QR / UPI scanning
# --------------------------------------------------------------------------
class UpiDetails(BaseModel):
    raw_uri: str
    action: str = Field(description="The UPI action, normally 'pay'.")
    payee_vpa: Optional[str] = Field(None, description="pa - payee UPI ID")
    payee_name: Optional[str] = Field(None, description="pn - payee name")
    amount_raw: Optional[str] = Field(None, description="am - amount exactly as encoded")
    amount: Optional[float] = Field(None, description="am parsed as a number (INR)")
    transaction_note: Optional[str] = Field(None, description="tn - note shown to the payer")
    currency: Optional[str] = Field(None, description="cu")
    merchant_code: Optional[str] = Field(None, description="mc")
    transaction_ref: Optional[str] = Field(None, description="tr")
    url_param: Optional[str] = Field(None, description="url")
    other_params: dict[str, str] = Field(default_factory=dict)
    duplicate_params: list[str] = Field(default_factory=list)


class VpaAnalysis(BaseModel):
    vpa: str
    local_part: Optional[str] = None
    handle: Optional[str] = None
    valid_format: bool
    handle_recognised: bool = False
    lookalike_of: Optional[str] = None
    similarity: Optional[float] = Field(None, description="RapidFuzz ratio (0-100) vs the handle it imitates.")


class UpiAnalysis(BaseModel):
    details: UpiDetails
    vpa: Optional[VpaAnalysis] = None
    flags: list[RiskFlag]


class QrPayloadResult(BaseModel):
    raw_payload: str
    payload_type: Literal["upi", "url", "text"]
    upi: Optional[UpiDetails] = None
    vpa: Optional[VpaAnalysis] = None
    url_scan: Optional[UrlScanResponse] = None
    risk: RiskAssessment
    triage: Optional[Triage] = None


class QrScanResponse(BaseModel):
    filename: Optional[str] = None
    qr_count: int
    results: list[QrPayloadResult]
    overall_risk: RiskAssessment
    scanned_at: datetime
    triage: Optional[Triage] = None


# --------------------------------------------------------------------------
# Phase 4: photo / file inspection and pasted-message checks
# --------------------------------------------------------------------------
class MediaForensics(BaseModel):
    """Technical details for the 'Technical Forensics' drawer."""

    detected_type: str = Field(description="What the bytes really are, e.g. 'png', 'jpeg', 'exe', 'zip', 'unknown'.")
    detected_label: str
    claimed_extension: Optional[str] = None
    claimed_mime: Optional[str] = None
    image_width: Optional[int] = None
    image_height: Optional[int] = None
    trailing_bytes: int = Field(0, description="Bytes found after the format's own end marker.")
    trailing_entropy: Optional[float] = Field(None, description="Shannon entropy (0-8) of the trailing bytes.")
    trailing_kind: Optional[str] = None
    metadata_links: list[str] = Field(default_factory=list)
    archive_entries: list[str] = Field(default_factory=list)
    pdf_features: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class MediaScanResponse(BaseModel):
    filename: Optional[str] = None
    size_bytes: int
    sha256: str
    forensics: MediaForensics
    qr_count: int = 0
    qr_results: list[QrPayloadResult] = Field(default_factory=list)
    risk: RiskAssessment
    triage: Optional[Triage] = None
    scanned_at: datetime


class MessageScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    text: str = Field(min_length=3, max_length=20000, description="The email, SMS or call script to check.")
    channel: Literal["email", "sms", "call", "whatsapp", "other"] = Field(
        "other", description="Where the message came from (used only to tailor the explanation).")


class ExtractedLink(BaseModel):
    shown_as: str = Field(description="The link exactly as written in the message.")
    url: str = Field(description="The cleaned-up address that was checked.")
    risk: RiskAssessment
    scam_category: Optional[str] = None
    nested_links: list[str] = Field(default_factory=list)


class ScamTactic(BaseModel):
    code: str
    label: str = Field(description="Plain-English name, e.g. 'Asks you to share an OTP'.")
    evidence: str = Field(description="A short quote from the message that triggered it.")


class Highlight(BaseModel):
    start: int
    end: int
    kind: Literal["link", "tactic"]
    label: str


class MessageScanResponse(BaseModel):
    channel: str
    char_count: int
    links: list[ExtractedLink] = Field(default_factory=list)
    tactics: list[ScamTactic] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    highlights: list[Highlight] = Field(default_factory=list)
    risk: RiskAssessment
    triage: Optional[Triage] = None
    scanned_at: datetime


class OwnerStatus(BaseModel):
    status: Literal["ok"] = "ok"
    version: str
    env: str
    zero_retention: bool
    sandbox_enabled: bool
    ai_triage: bool
    api_key_required: bool
    rate_limit_per_minute: int
    uptime_seconds: int


# --------------------------------------------------------------------------
# Phase 2 - browser sandbox
# --------------------------------------------------------------------------
class SandboxScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    url: str = Field(min_length=3, max_length=2048, examples=["https://example.com/"])
    static_scan: bool = Field(True, description="Also run the Phase 1 static URL checks (WHOIS/TLS).")


class BlockedRequest(BaseModel):
    url: str
    reason: Literal["internal_address", "risky_download", "bad_scheme", "dns_failure", "invalid_url", "request_limit", "resource_type"]


class DownloadAttempt(BaseModel):
    url: str
    filename: Optional[str] = None
    reason: str


class SandboxScanResponse(BaseModel):
    input_url: str
    final_url: str
    status: Literal["completed", "blocked", "timeout", "error", "unavailable"]
    error: Optional[str] = None
    page_title: Optional[str] = None
    navigation_chain: list[RedirectHop] = Field(default_factory=list)
    requests_made: int = 0
    external_hosts: list[str] = Field(default_factory=list)
    blocked_requests: list[BlockedRequest] = Field(default_factory=list)
    downloads: list[DownloadAttempt] = Field(default_factory=list)
    has_password_field: bool = False
    cross_domain_form_actions: list[str] = Field(default_factory=list)
    meta_refresh: bool = False
    chromium_sandbox: Optional[bool] = Field(None, description="False means Chromium's own OS sandbox could not be enabled.")
    static_scan: Optional[UrlScanResponse] = None
    risk: RiskAssessment
    scanned_at: datetime
