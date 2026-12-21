from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MedicoverUser:
    id: int
    username: str
    password: str
    label: str
    device_id: str
    user_agent: str
    refresh_token: str | None = None
    access_token: str | None = None
    token_expires_at: float | None = None
    auth_status: str = "pending"
    last_auth_error: str | None = None
    mfa_cooldown_until: float | None = None
    chat_internist_enabled: bool = True
    chat_channel_keyword: str = "internist"
    chat_poll_interval_seconds: int = 300
    chat_poll_jitter_seconds: int = 180
    chat_notify_cooldown_minutes: int = 10
    notify_on_close: bool = False
    repeat_while_open: bool = False
    always_notify_every_check: bool = True
    working_hours_only: bool = True
    last_chat_checked_at: str | None = None
    next_chat_check_at: str | None = None
    last_chat_available: bool | None = None
    last_chat_ewt_minutes: int | None = None
    last_chat_title: str | None = None
    last_chat_notified_at: str | None = None
    last_channels_json: str | None = None

    @property
    def display_name(self) -> str:
        if self.label and self.label.strip() and self.label.strip() != self.username:
            return f"{self.label.strip()} ({self.username})"
        return self.username


@dataclass
class ChatChannel:
    integration_id: str
    title: str
    is_available: bool
    ewt_in_minutes: int | None = None
    availability_text: str = ""
    is_video: bool = False
    specialties: list[str] = field(default_factory=list)
    region_id: int | None = None
    source: str = "telemedicine_chat"

    def to_dict(self) -> dict[str, Any]:
        return {
            "integration_id": self.integration_id,
            "title": self.title,
            "is_available": self.is_available,
            "ewt_in_minutes": self.ewt_in_minutes,
            "availability_text": self.availability_text,
            "is_video": self.is_video,
            "specialties": list(self.specialties),
            "region_id": self.region_id,
            "source": self.source,
        }


@dataclass
class AppointmentWatch:
    id: int
    user_id: int
    enabled: bool
    name: str
    region_id: int
    region_name: str
    specialty_id: int
    specialty_name: str
    clinic_id: int | None = None
    clinic_name: str | None = None
    doctor_id: int | None = None
    doctor_name: str | None = None
    date_from: str | None = None
    date_to: str | None = None
    time_from: str | None = None
    time_to: str | None = None
    slot_search_type: int = 0
    poll_interval_seconds: int = 180
    last_checked_at: str | None = None
    last_found_count: int = 0
    last_error: str | None = None


@dataclass
class AppointmentSlot:
    slot_key: str
    date_time: str
    doctor_id: int | None
    doctor_name: str
    clinic_id: int | None
    clinic_name: str
    specialty_id: int | None
    specialty_name: str
    visit_type: str | None = None
    booking_string: str | None = None

    @staticmethod
    def make_slot_key(
        date_time: str,
        doctor_id: int | None,
        clinic_id: int | None,
        specialty_id: int | None,
        booking_string: str | None = None,
    ) -> str:
        raw = f"{date_time}|{doctor_id or ''}|{clinic_id or ''}|{specialty_id or ''}|{(booking_string or '')[:32]}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def parse_default_users_json(raw_json: str) -> list[dict[str, Any]]:
    """Parse DEFAULT_USERS_JSON safely into normalized user dicts."""
    if not raw_json or not raw_json.strip():
        return []
    parsed = json.loads(raw_json)
    if not isinstance(parsed, list):
        raise ValueError("DEFAULT_USERS_JSON must be a JSON array")
    entries: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        username = str(item.get("username", "")).strip()
        password = str(item.get("password", ""))
        if not username or not password:
            continue
        entries.append(
            {
                "username": username,
                "password": password,
                "label": str(item.get("label") or username).strip(),
                "chat_internist_enabled": bool(item.get("chat_internist_enabled", True)),
                "chat_channel_keyword": str(item.get("chat_channel_keyword") or "internist").strip() or "internist",
                "chat_poll_interval_seconds": max(15, int(item.get("chat_poll_interval_seconds", 300))),
                "chat_poll_jitter_seconds": max(0, int(item.get("chat_poll_jitter_seconds", 180))),
                "chat_notify_cooldown_minutes": max(1, int(item.get("chat_notify_cooldown_minutes", 10))),
                "notify_on_close": bool(item.get("notify_on_close", False)),
                "repeat_while_open": bool(item.get("repeat_while_open", False)),
                "always_notify_every_check": bool(item.get("always_notify_every_check", True)),
                "working_hours_only": bool(item.get("working_hours_only", True)),
            }
        )
    return entries
