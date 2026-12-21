from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html import escape
from typing import Awaitable, Callable
from zoneinfo import ZoneInfo

from aiogram import Bot
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from medicover_bot.config import Settings
from medicover_bot.db import Database
from medicover_bot.git_sync import EncryptedGitStateSync
from medicover_bot.medicover.auth import (
    InvalidCredentialsError,
    MedicoverAuthError,
    MedicoverAuthenticator,
    MfaDeferredError,
    MfaGateError,
    MfaLimitExceededError,
    MfaVerificationError,
)
from medicover_bot.medicover.client import (
    MedicoverAPIError,
    MedicoverClient,
    RateLimitError,
    match_chat_channels,
)
from medicover_bot.models import (
    AppointmentSlot,
    AppointmentWatch,
    ChatChannel,
    MedicoverUser,
)

logger = logging.getLogger(__name__)

MEDICOVER_CHAT_URL = "https://online24.medicover.pl/telemedicine"
MEDICOVER_APPOINTMENTS_URL = "https://online24.medicover.pl/appointments/search/results"
WARSAW_TZ = ZoneInfo("Europe/Warsaw")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def is_medicover_working_hours(now_utc: datetime | None = None) -> tuple[bool, datetime]:
    """
    Return (in_working_hours, local_warsaw_dt) for Medicover Chat with a Doctor
    with a 15-minute buffer before opening and after closing (Europe/Warsaw):
    Mon-Fri: 06:45-00:15
    Sat-Sun: 07:45-00:15
    """
    utc = now_utc or _utc_now()
    local = utc.astimezone(WARSAW_TZ)
    minutes_of_day = local.hour * 60 + local.minute
    if minutes_of_day <= 15:
        return (True, local)
    start_minutes = (6 * 60 + 45) if local.weekday() < 5 else (7 * 60 + 45)
    return (minutes_of_day >= start_minutes, local)


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def _is_due(last_checked_iso: str | None, interval_seconds: int, now: datetime) -> bool:
    last_dt = _parse_iso(last_checked_iso)
    if last_dt is None:
        return True
    return (now - last_dt).total_seconds() >= max(15, interval_seconds - 5)


def compute_next_check_at(
    now: datetime,
    base_seconds: int,
    jitter_seconds: int,
) -> tuple[str, int]:
    """Compute a randomized next check timestamp: base_seconds + random(0..jitter_seconds)."""
    extra = random.randint(0, max(0, jitter_seconds))
    total = max(15, base_seconds) + extra
    return (now + timedelta(seconds=total)).isoformat(), total


def _is_chat_check_due(user: MedicoverUser, now: datetime) -> bool:
    next_dt = _parse_iso(user.next_chat_check_at)
    if next_dt is not None:
        return (next_dt - now).total_seconds() <= 3
    return _is_due(user.last_chat_checked_at, user.chat_poll_interval_seconds, now)


def _format_delay_human(seconds: int) -> str:
    mins, secs = divmod(max(0, seconds), 60)
    if secs == 0:
        return f"{mins}m"
    if mins == 0:
        return f"{secs}s"
    return f"{mins}m {secs}s"


def _cooldown_elapsed(last_notified_iso: str | None, cooldown_minutes: int, now: datetime) -> bool:
    last_dt = _parse_iso(last_notified_iso)
    if last_dt is None:
        return True
    return (now - last_dt) >= timedelta(minutes=max(1, cooldown_minutes))


@dataclass
class PendingMfaPrompt:
    chat_id: int
    user_id: int
    display_name: str
    channel: str
    future: asyncio.Future[str | None]


@dataclass
class ChatCheckResult:
    user: MedicoverUser
    ok: bool
    is_open: bool = False
    matched_channels: list[ChatChannel] = field(default_factory=list)
    all_channels: list[ChatChannel] = field(default_factory=list)
    error: str | None = None
    deferred: bool = False


@dataclass
class WatchCheckResult:
    watch: AppointmentWatch
    user: MedicoverUser
    ok: bool
    slots: list[AppointmentSlot] = field(default_factory=list)
    new_slots: list[AppointmentSlot] = field(default_factory=list)
    error: str | None = None
    deferred: bool = False


@dataclass
class SessionStats:
    started_at: datetime = field(default_factory=_utc_now)
    window_minutes: int | None = None
    total_chat_checks: int = 0
    chat_checks_ok: int = 0
    chat_checks_failed: int = 0
    chat_open_alerts: int = 0
    total_watch_checks: int = 0
    watch_checks_ok: int = 0
    watch_checks_failed: int = 0
    slot_alerts: int = 0

    def format_markdown_summary(self) -> str:
        elapsed_min = max(0.1, (_utc_now() - self.started_at).total_seconds() / 60.0)
        return (
            "## Medicover Monitor Session Summary\n\n"
            f"- **Duration:** {elapsed_min:.1f} min"
            + (f" (window: {self.window_minutes} min)\n" if self.window_minutes else "\n")
            + f"- **Internist Chat Checks:** {self.total_chat_checks} "
            f"(ok: {self.chat_checks_ok}, failed: {self.chat_checks_failed}, open alerts: {self.chat_open_alerts})\n"
            + f"- **Appointment Watch Checks:** {self.total_watch_checks} "
            f"(ok: {self.watch_checks_ok}, failed: {self.watch_checks_failed}, slot alerts: {self.slot_alerts})\n"
        )


ClientFactory = Callable[[MedicoverUser, MedicoverAuthenticator], MedicoverClient]


class MonitorService:
    """Coordinates Medicover auth, MFA prompts via Telegram, chat polling, and appointment watches."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        bot: Bot | None = None,
        git_sync: EncryptedGitStateSync | None = None,
        client_factory: ClientFactory | None = None,
        interactive_mfa_enabled: bool = True,
    ) -> None:
        self.db = db
        self.settings = settings
        self.bot = bot
        self.git_sync = git_sync
        self._client_factory = client_factory or (lambda u, a: MedicoverClient(u, a))
        self.interactive_mfa_enabled = interactive_mfa_enabled
        self._clients: dict[int, MedicoverClient] = {}
        self._pending_mfa: dict[int, PendingMfaPrompt] = {}
        self._mfa_lock = asyncio.Lock()
        self._check_lock = asyncio.Lock()
        self._state_dirty = False
        self._watch_next_check_at: dict[int, datetime] = {}
        self.stats = SessionStats()

    async def sync_state_now(self) -> bool:
        if self.git_sync is None:
            return False
        self._state_dirty = False
        return await self.git_sync.push_state()

    def mark_state_dirty(self) -> None:
        self._state_dirty = True

    def invalidate_client(self, user_id: int) -> None:
        self._clients.pop(user_id, None)

    def has_pending_mfa(self, chat_id: int) -> bool:
        prompt = self._pending_mfa.get(chat_id)
        return prompt is not None and not prompt.future.done()

    def get_pending_mfa(self, chat_id: int) -> PendingMfaPrompt | None:
        prompt = self._pending_mfa.get(chat_id)
        if prompt and not prompt.future.done():
            return prompt
        return None

    def submit_mfa_code(self, chat_id: int, code: str) -> bool:
        prompt = self._pending_mfa.get(chat_id)
        if prompt is None or prompt.future.done():
            return False
        prompt.future.set_result(code.strip())
        return True

    def cancel_mfa(self, chat_id: int) -> bool:
        prompt = self._pending_mfa.get(chat_id)
        if prompt is None or prompt.future.done():
            return False
        prompt.future.set_result(None)
        return True

    async def _resolve_notify_chat_id(self) -> int | None:
        owner = await self.db.get_owner_chat_id()
        if owner is not None:
            return owner
        if self.settings.telegram_chat_id is not None:
            return self.settings.telegram_chat_id
        allowed = await self.db.get_allowed_chat_ids()
        if allowed:
            return sorted(allowed)[0]
        if self.settings.allowed_chat_ids:
            return sorted(self.settings.allowed_chat_ids)[0]
        return None

    async def _persist_user_tokens(self, user: MedicoverUser) -> None:
        await self.db.update_user_tokens(
            user.id,
            device_id=user.device_id,
            user_agent=user.user_agent,
            refresh_token=user.refresh_token,
            access_token=user.access_token,
            token_expires_at=user.token_expires_at,
            auth_status=user.auth_status,
            last_auth_error=user.last_auth_error,
            mfa_cooldown_until=user.mfa_cooldown_until,
        )
        self._state_dirty = True

    async def _mfa_code_provider(self, user: MedicoverUser, channel: str) -> str | None:
        if not self.interactive_mfa_enabled:
            raise MfaDeferredError(
                f"MFA required for {user.display_name} via {channel}; deferred in one-shot mode."
            )
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None:
            raise MfaDeferredError(
                f"MFA required for {user.display_name} via {channel}, waiting for Telegram /start."
            )

        async with self._mfa_lock:
            loop = asyncio.get_running_loop()
            future: asyncio.Future[str | None] = loop.create_future()
            self._pending_mfa[chat_id] = PendingMfaPrompt(
                chat_id=chat_id,
                user_id=user.id,
                display_name=user.display_name,
                channel=channel,
                future=future,
            )
            timeout_min = max(1, int(self.settings.mfa_timeout_seconds // 60))
            await self.bot.send_message(
                chat_id=chat_id,
                text=(
                    f"🔐 <b>Medicover 2FA code required</b>\n"
                    f"Account: <b>{escape(user.display_name)}</b>\n"
                    f"Channel: <b>{escape(channel)}</b>\n\n"
                    f"Please reply with the <b>6-digit code</b> within {timeout_min} min "
                    f"(or send /cancel)."
                ),
                parse_mode="HTML",
            )
            try:
                return await asyncio.wait_for(future, timeout=self.settings.mfa_timeout_seconds)
            except asyncio.TimeoutError:
                await self.bot.send_message(
                    chat_id=chat_id,
                    text=f"⌛ 2FA verification timed out for <b>{escape(user.display_name)}</b>.",
                    parse_mode="HTML",
                )
                return None
            finally:
                self._pending_mfa.pop(chat_id, None)

    def get_client(self, user: MedicoverUser) -> MedicoverClient:
        existing = self._clients.get(user.id)
        if existing is not None:
            existing.user = user
            existing.authenticator.user = user
            return existing

        authenticator = MedicoverAuthenticator(
            user=user,
            mfa_code_provider=self._mfa_code_provider,
            token_persist_callback=self._persist_user_tokens,
            mfa_cooldown_seconds=self.settings.mfa_cooldown_seconds,
        )
        client = self._client_factory(user, authenticator)
        self._clients[user.id] = client
        return client

    async def authenticate_user(self, user_id: int, *, force_fresh_login: bool = False) -> MedicoverUser:
        user = await self.db.get_user(user_id)
        if user is None:
            raise ValueError(f"User {user_id} not found")

        if force_fresh_login:
            user.access_token = None
            user.refresh_token = None
            user.token_expires_at = None
            user.auth_status = "pending"
            user.last_auth_error = None
            await self._persist_user_tokens(user)

        client = self.get_client(user)
        try:
            await client.ensure_authenticated(allow_login=True, allow_interactive_mfa=True)
        except Exception as exc:
            if not user.last_auth_error:
                user.last_auth_error = str(exc)
            if user.auth_status == "pending":
                user.auth_status = "error"
            await self._persist_user_tokens(user)
            raise
        await self.sync_state_now()
        updated = await self.db.get_user(user_id)
        return updated or user

    async def verify_trusted_auth_all(self) -> None:
        """
        Attempt silent refresh or trusted-device login (without prompting for interactive 2FA)
        for all enabled users, persisting any fresh tokens into encrypted state.
        """
        users = await self.db.list_users()
        for user in users:
            if not user.chat_internist_enabled:
                continue
            if user.auth_status in ("invalid_credentials", "mfa_gate"):
                continue
            if user.mfa_cooldown_until and user.mfa_cooldown_until > time.time():
                continue
            client = self.get_client(user)
            try:
                await client.ensure_authenticated(allow_login=True, allow_interactive_mfa=False)
                logger.info("Trusted-device auth check OK for %s", user.display_name)
            except MfaDeferredError as exc:
                logger.info("Trusted-device auth deferred for %s: %s", user.display_name, exc)
            except Exception as exc:
                logger.warning("Trusted-device auth failed for %s: %s", user.display_name, exc)
        if self._state_dirty:
            await self.sync_state_now()

    async def _send_chat_open_alert(
        self,
        user: MedicoverUser,
        matched: list[ChatChannel],
        *,
        is_reminder: bool = False,
        warsaw_time_str: str | None = None,
    ) -> None:
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None:
            return

        ts = warsaw_time_str or _utc_now().astimezone(WARSAW_TZ).strftime("%H:%M")
        available = [ch for ch in matched if ch.is_available] or matched
        lines = [
            "🔔 <b>Medicover Chat Reminder!</b>" if is_reminder else "🟢 <b>Chat with a Doctor (Internist) IS OPEN!</b>",
            f"Account: <b>{escape(user.display_name)}</b>",
            f"🕒 Checked at <b>{ts} Warsaw</b>",
            "",
        ]
        for ch in available[:5]:
            ewt = (
                f"~{ch.ewt_in_minutes} min wait"
                if ch.ewt_in_minutes is not None
                else "Available now"
            )
            lines.append(f"• <b>{escape(ch.title)}</b> — {escape(ewt)}")
            if ch.availability_text:
                lines.append(f"  <i>{escape(ch.availability_text)}</i>")

        lines.append("")
        lines.append(f"👉 <a href=\"{MEDICOVER_CHAT_URL}\">Open Chat with a Doctor</a>")

        markup = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="⏹ Stop Seeking Internist Chat",
                        callback_data=f"chat_toggle:{user.id}:0",
                    )
                ],
                [
                    InlineKeyboardButton(
                        text="🔄 Check Again Now",
                        callback_data=f"user_check:{user.id}",
                    ),
                    InlineKeyboardButton(
                        text="👤 Open User",
                        callback_data=f"user:{user.id}",
                    ),
                ],
            ]
        )
        await self.bot.send_message(
            chat_id=chat_id,
            text="\n".join(lines),
            parse_mode="HTML",
            reply_markup=markup,
            disable_web_page_preview=True,
        )
        self.stats.chat_open_alerts += 1

    async def _send_chat_closed_status(
        self,
        user: MedicoverUser,
        matched: list[ChatChannel],
        *,
        warsaw_time_str: str,
        next_delay_sec: int | None = None,
        next_check_warsaw_str: str | None = None,
    ) -> None:
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None:
            return
        if next_delay_sec is not None and next_check_warsaw_str:
            next_info = f"next check in ~{_format_delay_human(next_delay_sec)} at {next_check_warsaw_str} Warsaw"
        else:
            next_min = max(1, round(user.chat_poll_interval_seconds / 60))
            next_info = f"next check in ~{next_min} min"
        lines = [
            "⚪ <b>Internist Chat: NOT AVAILABLE</b>",
            f"Account: <b>{escape(user.display_name)}</b>",
            f"🕒 <b>{warsaw_time_str} Warsaw</b> ({next_info})",
        ]
        if matched:
            ch = matched[0]
            lines.append(f"Channel: {escape(ch.title)}")
            if ch.availability_text:
                lines.append(f"<i>{escape(ch.availability_text)}</i>")
        else:
            lines.append(f"No channel matched keyword <code>{escape(user.chat_channel_keyword)}</code>.")
        lines.append("")
        lines.append(f"👉 <a href=\"{MEDICOVER_CHAT_URL}\">Open Chat with a Doctor</a>")
        markup = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="🔄 Check Again Now",
                        callback_data=f"user_check:{user.id}",
                    ),
                    InlineKeyboardButton(
                        text="⏹ Stop Seeking",
                        callback_data=f"chat_toggle:{user.id}:0",
                    ),
                ]
            ]
        )
        await self.bot.send_message(
            chat_id=chat_id,
            text="\n".join(lines),
            parse_mode="HTML",
            reply_markup=markup,
            disable_web_page_preview=True,
        )

    async def _send_check_error_alert(
        self,
        user: MedicoverUser,
        error_text: str,
        *,
        warsaw_time_str: str,
    ) -> None:
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None:
            return
        markup = InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="🔐 Re-authenticate / 2FA",
                        callback_data=f"user_reauth:{user.id}",
                    ),
                    InlineKeyboardButton(
                        text="🔄 Retry Now",
                        callback_data=f"user_check:{user.id}",
                    ),
                ]
            ]
        )
        await self.bot.send_message(
            chat_id=chat_id,
            text=(
                f"⚠️ <b>Medicover Check Error</b>\n"
                f"Account: <b>{escape(user.display_name)}</b>\n"
                f"🕒 <b>{warsaw_time_str} Warsaw</b>\n\n"
                f"<i>{escape(error_text[:500])}</i>"
            ),
            parse_mode="HTML",
            reply_markup=markup,
            disable_web_page_preview=True,
        )

    async def _send_chat_closed_notice(self, user: MedicoverUser, matched: list[ChatChannel]) -> None:
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None:
            return
        title = matched[0].title if matched else f"Chat ({user.chat_channel_keyword})"
        await self.bot.send_message(
            chat_id=chat_id,
            text=(
                f"⚪ <b>Chat closed</b> for <b>{escape(user.display_name)}</b>\n"
                f"Channel: {escape(title)}"
            ),
            parse_mode="HTML",
            disable_notification=True,
        )

    async def check_user_internist_chat(self, user_id: int, *, manual: bool = False) -> ChatCheckResult:
        user = await self.db.get_user(user_id)
        if user is None:
            raise ValueError(f"User {user_id} not found")

        now = _utc_now()
        now_iso = now.isoformat()
        in_hours, local_dt = is_medicover_working_hours(now)
        warsaw_time_str = local_dt.strftime("%H:%M")

        if not manual:
            if not user.chat_internist_enabled:
                return ChatCheckResult(user=user, ok=True, deferred=True)
            if user.working_hours_only and not in_hours:
                return ChatCheckResult(
                    user=user,
                    ok=True,
                    deferred=True,
                    error="Outside Medicover working hours",
                )
            if user.auth_status in ("invalid_credentials", "mfa_gate"):
                return ChatCheckResult(user=user, ok=False, deferred=True, error=user.last_auth_error)
            if user.mfa_cooldown_until and user.mfa_cooldown_until > time.time():
                return ChatCheckResult(user=user, ok=False, deferred=True, error=user.last_auth_error)
            if user.auth_status == "mfa_required" and not user.refresh_token:
                return ChatCheckResult(user=user, ok=False, deferred=True, error="Waiting for interactive 2FA")

        notify_chat = await self._resolve_notify_chat_id()
        allow_interactive_mfa = self.interactive_mfa_enabled and (
            manual or (notify_chat is not None and user.auth_status in ("pending", "authenticated"))
        )

        self.stats.total_chat_checks += 1
        client = self.get_client(user)
        next_check_iso, next_delay_sec = compute_next_check_at(
            now,
            user.chat_poll_interval_seconds,
            user.chat_poll_jitter_seconds,
        )
        next_check_dt = _parse_iso(next_check_iso)
        next_check_warsaw_str = (
            next_check_dt.astimezone(WARSAW_TZ).strftime("%H:%M")
            if next_check_dt is not None
            else None
        )

        try:
            channels = await client.get_telemedicine_chats(
                allow_login=True,
                allow_interactive_mfa=allow_interactive_mfa,
                include_async_tiles=manual,
                force_refresh_channels=manual,
            )
        except MfaDeferredError as exc:
            self.stats.chat_checks_ok += 1
            return ChatCheckResult(user=user, ok=True, deferred=True, error=str(exc))
        except (InvalidCredentialsError, MfaGateError, MfaLimitExceededError, MfaVerificationError, MedicoverAuthError) as exc:
            self.stats.chat_checks_failed += 1
            if isinstance(exc, MfaVerificationError):
                user.auth_status = "mfa_required"
            elif user.auth_status not in ("invalid_credentials", "mfa_gate", "mfa_cooldown"):
                user.auth_status = "error"
            user.last_auth_error = str(exc)
            await self._persist_user_tokens(user)
            await self.db.update_user_chat_checked_at(
                user.id,
                now_iso,
                next_check_at=next_check_iso,
            )
            self._state_dirty = True
            await self.db.add_check_history(user.id, "chat", False, str(exc))
            if not manual and user.chat_internist_enabled:
                await self._send_check_error_alert(user, str(exc), warsaw_time_str=warsaw_time_str)
            return ChatCheckResult(user=user, ok=False, error=str(exc))
        except RateLimitError as exc:
            self.stats.chat_checks_failed += 1
            backoff_sec = max(next_delay_sec, exc.retry_after or 0) + random.randint(120, 360)
            backoff_iso = (now + timedelta(seconds=backoff_sec)).isoformat()
            await self.db.update_user_chat_checked_at(
                user.id,
                now_iso,
                next_check_at=backoff_iso,
            )
            self._state_dirty = True
            err_msg = f"{exc} — backing off ~{_format_delay_human(backoff_sec)}"
            await self.db.add_check_history(user.id, "chat", False, err_msg)
            if not manual and user.chat_internist_enabled:
                await self._send_check_error_alert(user, err_msg, warsaw_time_str=warsaw_time_str)
            return ChatCheckResult(user=user, ok=False, error=err_msg)
        except (MedicoverAPIError, Exception) as exc:
            self.stats.chat_checks_failed += 1
            await self.db.update_user_chat_checked_at(
                user.id,
                now_iso,
                next_check_at=next_check_iso,
            )
            self._state_dirty = True
            await self.db.add_check_history(user.id, "chat", False, str(exc))
            if not manual and user.chat_internist_enabled:
                await self._send_check_error_alert(user, str(exc), warsaw_time_str=warsaw_time_str)
            return ChatCheckResult(user=user, ok=False, error=str(exc))

        matched = match_chat_channels(channels, keyword=user.chat_channel_keyword)
        is_open = any(ch.is_available for ch in matched)
        primary = next((ch for ch in matched if ch.is_available), matched[0] if matched else None)
        ewt_minutes = primary.ewt_in_minutes if primary else None
        title = primary.title if primary else None
        channels_json = json.dumps([ch.to_dict() for ch in channels], ensure_ascii=False)

        prev_open = user.last_chat_available
        notified_at_to_save: str | None = None

        if not manual and user.chat_internist_enabled:
            if is_open:
                if user.always_notify_every_check or prev_open is not True:
                    await self._send_chat_open_alert(
                        user,
                        matched,
                        is_reminder=False,
                        warsaw_time_str=warsaw_time_str,
                    )
                    notified_at_to_save = now_iso
                elif user.repeat_while_open and _cooldown_elapsed(
                    user.last_chat_notified_at,
                    user.chat_notify_cooldown_minutes,
                    now,
                ):
                    await self._send_chat_open_alert(
                        user,
                        matched,
                        is_reminder=True,
                        warsaw_time_str=warsaw_time_str,
                    )
                    notified_at_to_save = now_iso
            else:
                if user.always_notify_every_check:
                    await self._send_chat_closed_status(
                        user,
                        matched,
                        warsaw_time_str=warsaw_time_str,
                        next_delay_sec=next_delay_sec,
                        next_check_warsaw_str=next_check_warsaw_str,
                    )
                    notified_at_to_save = now_iso
                elif prev_open is True and user.notify_on_close:
                    await self._send_chat_closed_notice(user, matched)

        updated_user = await self.db.update_user_chat_state(
            user.id,
            checked_at=now_iso,
            available=is_open,
            ewt_minutes=ewt_minutes,
            title=title,
            channels_json=channels_json,
            notified_at=notified_at_to_save,
            next_check_at=next_check_iso,
        )
        assert updated_user is not None

        self._state_dirty = True

        self.stats.chat_checks_ok += 1
        summary = (
            f"{title or user.chat_channel_keyword}: {'OPEN' if is_open else 'closed'}"
            + (f" ({ewt_minutes}m)" if ewt_minutes is not None else "")
        )
        await self.db.add_check_history(user.id, "chat", True, summary)

        return ChatCheckResult(
            user=updated_user,
            ok=True,
            is_open=is_open,
            matched_channels=matched,
            all_channels=channels,
        )

    async def _send_slots_alert(
        self,
        user: MedicoverUser,
        watch: AppointmentWatch,
        new_slots: list[AppointmentSlot],
    ) -> None:
        chat_id = await self._resolve_notify_chat_id()
        if chat_id is None or self.bot is None or not new_slots:
            return

        lines = [
            "📅 <b>New Medicover Appointment Slot(s) Found!</b>",
            f"Account: <b>{escape(user.display_name)}</b>",
            f"Watch: <b>{escape(watch.name)}</b> ({escape(watch.specialty_name)})",
            "",
        ]
        for slot in new_slots[:10]:
            pretty_dt = slot.date_time.replace("T", " ")[:16]
            lines.append(
                f"• <b>{escape(pretty_dt)}</b> — {escape(slot.doctor_name)} @ {escape(slot.clinic_name)}"
            )
        if len(new_slots) > 10:
            lines.append(f"<i>…and {len(new_slots) - 10} more slot(s).</i>")

        lines.append("")
        lines.append(f"👉 <a href=\"{MEDICOVER_APPOINTMENTS_URL}\">Book on Medicover OnLine</a>")
        await self.bot.send_message(
            chat_id=chat_id,
            text="\n".join(lines),
            parse_mode="HTML",
            disable_web_page_preview=True,
        )
        self.stats.slot_alerts += 1

    async def check_watch(self, watch_id: int, *, manual: bool = False) -> WatchCheckResult:
        watch = await self.db.get_watch(watch_id)
        if watch is None:
            raise ValueError(f"Watch {watch_id} not found")
        user = await self.db.get_user(watch.user_id)
        if user is None:
            raise ValueError(f"User {watch.user_id} for watch {watch_id} not found")

        if not manual:
            if not watch.enabled:
                return WatchCheckResult(watch=watch, user=user, ok=True, deferred=True)
            if user.auth_status in ("invalid_credentials", "mfa_gate"):
                return WatchCheckResult(watch=watch, user=user, ok=False, deferred=True, error=user.last_auth_error)
            if user.mfa_cooldown_until and user.mfa_cooldown_until > time.time():
                return WatchCheckResult(watch=watch, user=user, ok=False, deferred=True, error=user.last_auth_error)
            if user.auth_status == "mfa_required" and not user.refresh_token:
                return WatchCheckResult(watch=watch, user=user, ok=False, deferred=True, error="Waiting for interactive 2FA")

        notify_chat = await self._resolve_notify_chat_id()
        allow_interactive_mfa = self.interactive_mfa_enabled and (
            manual or (notify_chat is not None and user.auth_status in ("pending", "authenticated"))
        )

        self.stats.total_watch_checks += 1
        client = self.get_client(user)
        now_iso = _utc_now().isoformat()

        try:
            slots = await client.search_appointments(
                watch,
                allow_login=True,
                allow_interactive_mfa=allow_interactive_mfa,
            )
        except MfaDeferredError as exc:
            self.stats.watch_checks_ok += 1
            return WatchCheckResult(watch=watch, user=user, ok=True, deferred=True, error=str(exc))
        except Exception as exc:
            self.stats.watch_checks_failed += 1
            await self.db.update_watch_state(watch.id, checked_at=now_iso, found_count=0, last_error=str(exc))
            await self.db.add_check_history(user.id, "watch", False, f"{watch.name}: {exc}")
            return WatchCheckResult(watch=watch, user=user, ok=False, error=str(exc))

        unseen_keys = await self.db.filter_unnotified_slots(watch.id, [s.slot_key for s in slots])
        new_slots = [s for s in slots if s.slot_key in unseen_keys]

        if new_slots and (not manual or watch.enabled):
            await self._send_slots_alert(user, watch, new_slots)
            await self.db.mark_slots_notified(watch.id, [s.slot_key for s in new_slots])
            self._state_dirty = True

        updated_watch = await self.db.update_watch_state(
            watch.id,
            checked_at=now_iso,
            found_count=len(slots),
            last_error=None,
        )
        assert updated_watch is not None
        self.stats.watch_checks_ok += 1
        await self.db.add_check_history(
            user.id,
            "watch",
            True,
            f"{watch.name}: {len(slots)} slot(s), {len(new_slots)} new",
        )
        return WatchCheckResult(
            watch=updated_watch,
            user=user,
            ok=True,
            slots=slots,
            new_slots=new_slots,
        )

    async def run_due_checks(self, *, force_all: bool = False) -> tuple[list[ChatCheckResult], list[WatchCheckResult]]:
        """Run all due (or forced) chat and appointment checks sequentially per user."""
        chat_results: list[ChatCheckResult] = []
        watch_results: list[WatchCheckResult] = []

        async with self._check_lock:
            now = _utc_now()
            users = await self.db.list_users()
            for user in users:
                if force_all or (
                    user.chat_internist_enabled
                    and _is_chat_check_due(user, now)
                ):
                    res = await self.check_user_internist_chat(user.id, manual=force_all)
                    chat_results.append(res)

                watches = await self.db.list_watches(user_id=user.id)
                for watch in watches:
                    next_watch_dt = self._watch_next_check_at.get(watch.id)
                    watch_due = (
                        (next_watch_dt - now).total_seconds() <= 3
                        if next_watch_dt is not None
                        else _is_due(watch.last_checked_at, watch.poll_interval_seconds, now)
                    )
                    if force_all or (watch.enabled and watch_due):
                        wres = await self.check_watch(watch.id, manual=force_all)
                        watch_results.append(wres)
                        self._watch_next_check_at[watch.id] = now + timedelta(
                            seconds=max(30, watch.poll_interval_seconds) + random.randint(0, 45)
                        )

            await self.db.prune_old_records()
            if self._state_dirty:
                await self.sync_state_now()

        return chat_results, watch_results
