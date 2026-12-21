from __future__ import annotations

import logging
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

_REDACT_LOCK = threading.Lock()
_REGISTERED_SECRETS: set[str] = set()

_TELEGRAM_TOKEN_RE = re.compile(r"\b\d{6,14}:[A-Za-z0-9_-]{20,}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"((?:refresh_token|access_token|password|Input\.Password|client_secret|Authorization)\s*[=:]\s*)([^\s&,\"'\}]+)",
    re.IGNORECASE,
)


def register_secret_for_redaction(secret: str | None) -> None:
    """Register a sensitive string so logging filters mask it from all output."""
    if not secret:
        return
    cleaned = secret.strip()
    if len(cleaned) < 4:
        return
    with _REDACT_LOCK:
        _REGISTERED_SECRETS.add(cleaned)


def redact_secrets(text: str) -> str:
    """Mask registered secrets and token/password patterns in a string."""
    if not text:
        return text
    masked = _TELEGRAM_TOKEN_RE.sub("***TELEGRAM_TOKEN***", text)
    masked = _BEARER_RE.sub(r"\1***", masked)
    masked = _KV_SECRET_RE.sub(r"\1***", masked)
    with _REDACT_LOCK:
        secrets_snapshot = sorted(_REGISTERED_SECRETS, key=len, reverse=True)
    for secret in secrets_snapshot:
        if secret in masked:
            masked = masked.replace(secret, "***")
    return masked


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips sensitive tokens and passwords from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_secrets(rendered)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
            elif isinstance(record.msg, str):
                record.msg = redact_secrets(record.msg)
        except Exception:
            pass
        return True


def _parse_optional_int(raw: str | None) -> int | None:
    if not raw or not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _parse_chat_id_set(raw: str | None, primary: int | None) -> set[int]:
    ids: set[int] = set()
    if primary is not None:
        ids.add(primary)
    if raw:
        for chunk in raw.split(","):
            val = _parse_optional_int(chunk)
            if val is not None:
                ids.add(val)
    return ids


@dataclass
class Settings:
    telegram_bot_token: str = ""
    telegram_chat_id: int | None = None
    allowed_chat_ids: set[int] = field(default_factory=set)
    state_encryption_key: str = ""
    default_users_json: str = "[]"
    database_path: Path = Path("data/medicover_bot.db")
    encrypted_state_path: Path = Path("data/state.enc")
    default_chat_poll_interval_seconds: int = 300
    default_chat_poll_jitter_seconds: int = 180
    default_appointment_poll_interval_seconds: int = 180
    mfa_timeout_seconds: int = 300
    mfa_cooldown_seconds: int = 3600

    @classmethod
    def from_env(cls, load_env_file: bool = True) -> "Settings":
        if load_env_file:
            load_dotenv(override=False)

        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = _parse_optional_int(os.getenv("TELEGRAM_CHAT_ID"))
        allowed_ids = _parse_chat_id_set(
            os.getenv("ALLOWED_TELEGRAM_CHAT_IDS"),
            chat_id,
        )
        enc_key = os.getenv("STATE_ENCRYPTION_KEY", "").strip()
        default_users = os.getenv("DEFAULT_USERS_JSON", "[]").strip() or "[]"
        db_path = Path(os.getenv("DATABASE_PATH", "data/medicover_bot.db").strip() or "data/medicover_bot.db")
        enc_path = Path(os.getenv("ENCRYPTED_STATE_PATH", "data/state.enc").strip() or "data/state.enc")

        chat_interval = _parse_optional_int(os.getenv("DEFAULT_CHAT_POLL_INTERVAL_SECONDS")) or 300
        chat_jitter_raw = _parse_optional_int(os.getenv("DEFAULT_CHAT_POLL_JITTER_SECONDS"))
        chat_jitter = 180 if chat_jitter_raw is None else max(0, chat_jitter_raw)
        appt_interval = _parse_optional_int(os.getenv("DEFAULT_APPOINTMENT_POLL_INTERVAL_SECONDS")) or 180
        mfa_timeout = _parse_optional_int(os.getenv("MFA_TIMEOUT_SECONDS")) or 300
        mfa_cooldown = _parse_optional_int(os.getenv("MFA_COOLDOWN_SECONDS")) or 3600

        register_secret_for_redaction(token)
        register_secret_for_redaction(enc_key)

        return cls(
            telegram_bot_token=token,
            telegram_chat_id=chat_id,
            allowed_chat_ids=allowed_ids,
            state_encryption_key=enc_key,
            default_users_json=default_users,
            database_path=db_path,
            encrypted_state_path=enc_path,
            default_chat_poll_interval_seconds=max(15, chat_interval),
            default_chat_poll_jitter_seconds=chat_jitter,
            default_appointment_poll_interval_seconds=max(30, appt_interval),
            mfa_timeout_seconds=max(30, mfa_timeout),
            mfa_cooldown_seconds=max(60, mfa_cooldown),
        )


def configure_logging(level: int = logging.INFO) -> None:
    """Configure root logging with secret redaction on every handler."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        force=True,
    )
    redactor = SecretRedactingFilter()
    root = logging.getLogger()
    root.addFilter(redactor)
    for handler in root.handlers:
        handler.addFilter(redactor)
    # Keep httpx/aiogram HTTP request URL logs from leaking bot tokens
    logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
