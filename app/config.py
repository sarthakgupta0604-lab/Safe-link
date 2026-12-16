"""config.py - the ONE place where SafeLink reads its configuration.

Everything comes from environment variables (never from source code) and is validated at start-up.
Error messages name the variable but never print its value, so a bad secret cannot leak into logs.

Environment variables
---------------------
SAFELINK_ENV                    "local" (default) or "production" (anything else counts as production)
SAFELINK_API_KEY                16+ chars. When set, /api/* and /check/* need header X-API-Key
SAFELINK_OWNER_TOKEN            16+ chars. Enables GET /owner/status (header X-Owner-Token). Unset = route answers 503
SAFELINK_RATE_LIMIT             requests / minute / client for scan routes (default 30)
SAFELINK_OWNER_RATE_LIMIT       requests / minute / client for /owner/* (default 10; throttles token guessing)
SAFELINK_SANDBOX_ENABLED        1 = register POST /api/scan/sandbox (Playwright needed)
SAFELINK_SANDBOX_RATE_LIMIT     sandbox scans / minute / client (default 5)
SAFELINK_CORS_ORIGINS           extra comma-separated origins allowed to call the API (exact origins, no "*")
SAFELINK_AI_TRIAGE              true = optional AI re-wording of triage text (read by app/triage.py; off by default)

Zero retention is not a setting: SafeLink has no database, no upload folder and no scan history, so there is
nothing to switch off. See app/security.py for how that is enforced (no-store headers, in-memory handling,
redacted logs).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional

MIN_SECRET_LENGTH = 16
MIN_API_KEY_LENGTH = MIN_SECRET_LENGTH
MIN_OWNER_TOKEN_LENGTH = MIN_SECRET_LENGTH

_ORIGIN_RE = re.compile(r"^(https?://[A-Za-z0-9.\-]+(:\d{1,5})?|chrome-extension://[a-p]{32})$")


class ConfigError(RuntimeError):
    """Raised at start-up for unsafe or invalid configuration (never includes secret values)."""


def _env_int(env: Mapping[str, str], name: str, default: int, minimum: int = 1) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a whole number.") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}.")
    return value


def _env_flag(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_secret(env: Mapping[str, str], name: str) -> Optional[str]:
    value = env.get(name, "").strip() or None
    if value is not None and len(value) < MIN_SECRET_LENGTH:
        raise ConfigError(f"{name} must be at least {MIN_SECRET_LENGTH} characters.")
    return value


def _env_origins(env: Mapping[str, str], name: str) -> tuple[str, ...]:
    origins = []
    for item in env.get(name, "").split(","):
        item = item.strip().rstrip("/")
        if not item:
            continue
        if not _ORIGIN_RE.match(item):
            raise ConfigError(f"{name} must list exact origins such as http://127.0.0.1:8000 (no wildcards, no paths).")
        origins.append(item)
    return tuple(dict.fromkeys(origins))


@dataclass(frozen=True)
class Settings:
    env: str = "local"                         # "local" or "production"
    api_key: Optional[str] = field(default=None, repr=False)   # repr=False: a logged Settings never shows secrets
    rate_limit_per_minute: int = 30
    sandbox_rate_limit_per_minute: int = 5
    max_json_body_bytes: int = 16 * 1024
    max_upload_body_bytes: int = 5 * 1024 * 1024 + 64 * 1024
    sandbox_enabled: bool = False
    # ---- Phase 4 ----
    owner_token: Optional[str] = field(default=None, repr=False)
    owner_rate_limit_per_minute: int = 10
    max_message_body_bytes: int = 96 * 1024    # 20,000 characters of text, even at 4 bytes each, plus JSON overhead
    cors_origins: tuple[str, ...] = ()
    ai_triage: bool = False                    # informational; app/triage.py reads the same variable itself
    public_web: bool = False                   # allow public browser traffic when SAFELINK_PUBLIC_WEB=1

    @property
    def is_local(self) -> bool:
        return self.env == "local"

    @property
    def docs_enabled(self) -> bool:
        """Interactive docs / OpenAPI schema are only served in local development."""
        return self.is_local

    @property
    def zero_retention(self) -> bool:
        """Always True: nothing is stored, cached or written to disk (see module docstring)."""
        return True

    @property
    def owner_enabled(self) -> bool:
        return bool(self.owner_token)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "Settings":
        env = os.environ if env is None else env
        mode = env.get("SAFELINK_ENV", "local").strip().lower() or "local"
        if mode != "local":
            mode = "production"  # unknown values fail safe
        return cls(
            env=mode,
            api_key=_env_secret(env, "SAFELINK_API_KEY"),
            rate_limit_per_minute=_env_int(env, "SAFELINK_RATE_LIMIT", 30),
            sandbox_rate_limit_per_minute=_env_int(env, "SAFELINK_SANDBOX_RATE_LIMIT", 5),
            sandbox_enabled=_env_flag(env, "SAFELINK_SANDBOX_ENABLED"),
            owner_token=_env_secret(env, "SAFELINK_OWNER_TOKEN"),
            owner_rate_limit_per_minute=_env_int(env, "SAFELINK_OWNER_RATE_LIMIT", 10),
            cors_origins=_env_origins(env, "SAFELINK_CORS_ORIGINS"),
            ai_triage=_env_flag(env, "SAFELINK_AI_TRIAGE"),
            public_web=_env_flag(env, "SAFELINK_PUBLIC_WEB"),
        )
