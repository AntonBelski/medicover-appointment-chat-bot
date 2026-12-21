from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone
from html import escape
from typing import Any, Awaitable, Callable

from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BotCommand, CallbackQuery, Message, TelegramObject

from medicover_bot.config import Settings, register_secret_for_redaction
from medicover_bot.db import Database
from medicover_bot.keyboards import (
    adduser_seek_choice_keyboard,
    adduser_skip_label_keyboard,
    appointments_overview_keyboard,
    chat_quick_toggle_keyboard,
    confirm_delete_user_keyboard,
    main_menu_keyboard,
    paged_items_keyboard,
    user_panel_keyboard,
    user_settings_keyboard,
    user_watches_keyboard,
    users_list_keyboard,
    watch_dates_keyboard,
)
from medicover_bot.medicover.auth import pick_user_agent
from medicover_bot.models import MedicoverUser
from medicover_bot.services.monitor import (
    WARSAW_TZ,
    ChatCheckResult,
    MonitorService,
    is_medicover_working_hours,
)

logger = logging.getLogger(__name__)

POLL_INTERVAL_STEPS = [60, 180, 300, 600]
JITTER_STEPS = [0, 60, 180, 300]
COOLDOWN_STEPS = [5, 10, 30]


class AddUserStates(StatesGroup):
    waiting_username = State()
    waiting_password = State()
    waiting_label = State()
    waiting_seek_choice = State()


class EditUserStates(StatesGroup):
    waiting_keyword = State()
    waiting_label = State()


class AddWatchStates(StatesGroup):
    choosing_region = State()
    choosing_specialty = State()
    choosing_clinic = State()
    waiting_dates = State()


class AccessControlMiddleware(BaseMiddleware):
    """Ensure only authorized Telegram chat IDs can control accounts and credentials."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        chat_id: int | None = None
        is_start_command = False
        if isinstance(event, Message):
            chat_id = event.chat.id
            text = (event.text or "").strip()
            is_start_command = text.startswith("/start")
        elif isinstance(event, CallbackQuery):
            chat_id = event.message.chat.id if event.message else event.from_user.id

        if chat_id is None:
            return None

        allowed = set(self.settings.allowed_chat_ids) | await self.db.get_allowed_chat_ids()
        if allowed:
            if chat_id not in allowed:
                if isinstance(event, Message):
                    await event.answer("⛔ Unauthorized.")
                elif isinstance(event, CallbackQuery):
                    await event.answer("⛔ Unauthorized.", show_alert=True)
                return None
            return await handler(event, data)

        # No owner registered anywhere yet: allow /start to claim ownership
        if is_start_command:
            return await handler(event, data)

        if isinstance(event, Message):
            await event.answer("👋 Send /start first to claim ownership of this bot.")
        elif isinstance(event, CallbackQuery):
            await event.answer("Send /start first to claim ownership.", show_alert=True)
        return None


async def _safe_edit_or_send(
    target: Message | CallbackQuery,
    text: str,
    reply_markup=None,
) -> None:
    if isinstance(target, CallbackQuery):
        msg = target.message
        if msg is None:
            await target.answer()
            return
        try:
            await msg.edit_text(
                text,
                parse_mode="HTML",
                reply_markup=reply_markup,
                disable_web_page_preview=True,
            )
        except TelegramBadRequest as exc:
            if "message is not modified" not in str(exc).lower():
                await msg.answer(
                    text,
                    parse_mode="HTML",
                    reply_markup=reply_markup,
                    disable_web_page_preview=True,
                )
        try:
            await target.answer()
        except Exception:
            pass
        return

    await target.answer(
        text,
        parse_mode="HTML",
        reply_markup=reply_markup,
        disable_web_page_preview=True,
    )


def _format_user_chat_badge(user: MedicoverUser) -> str:
    seek = "▶️ Seeking ON" if user.chat_internist_enabled else "⏸ Seeking OFF"
    if user.last_chat_available is True:
        ewt = f" (~{user.last_chat_ewt_minutes}m)" if user.last_chat_ewt_minutes is not None else ""
        status = f"🟢 OPEN{ewt}"
    elif user.last_chat_available is False:
        status = "⚪ closed"
    else:
        status = "❔ not checked"
    return f"{seek} | {status}"


def _format_dashboard_text(users: list[MedicoverUser], watch_count: int) -> str:
    lines = [
        "🏥 <b>Medicover Monitor Dashboard</b>",
        f"Accounts: <b>{len(users)}</b> | Appointment watches: <b>{watch_count}</b>",
        "",
    ]
    if not users:
        lines.append("No Medicover users configured yet. Tap <b>➕ Add User</b> or send /adduser.")
    else:
        for user in users:
            auth_icon = "✅" if user.auth_status == "authenticated" else f"🔐 ({user.auth_status})"
            lines.append(
                f"• <b>{escape(user.display_name)}</b> — {auth_icon}\n"
                f"  Internist Chat: {escape(_format_user_chat_badge(user))}"
            )
    return "\n".join(lines)


def _format_working_hours_status() -> str:
    in_hours, local_dt = is_medicover_working_hours()
    clock = local_dt.strftime("%Y-%m-%d %H:%M")
    if in_hours:
        return f"🟢 active ({clock} Warsaw)"
    return f"🌙 outside working hours ({clock} Warsaw — Mon–Fri 06:45–00:15, Sat–Sun 07:45–00:15)"


def _format_poll_schedule(user: MedicoverUser) -> str:
    base_m = (
        f"{user.chat_poll_interval_seconds // 60}m"
        if user.chat_poll_interval_seconds % 60 == 0
        else f"{user.chat_poll_interval_seconds}s"
    )
    if user.chat_poll_jitter_seconds <= 0:
        return base_m
    j_m = (
        f"{user.chat_poll_jitter_seconds // 60}m"
        if user.chat_poll_jitter_seconds % 60 == 0
        else f"{user.chat_poll_jitter_seconds}s"
    )
    return f"{base_m} + 0–{j_m} random"


def _format_next_check(user: MedicoverUser) -> str:
    if not user.next_chat_check_at:
        return "pending"
    try:
        dt_val = datetime.fromisoformat(user.next_chat_check_at)
        if dt_val.tzinfo is None:
            dt_val = dt_val.replace(tzinfo=timezone.utc)
        return dt_val.astimezone(WARSAW_TZ).strftime("%H:%M:%S Warsaw")
    except ValueError:
        return user.next_chat_check_at


def _format_user_panel_text(user: MedicoverUser, watch_count: int) -> str:
    last_checked = user.last_chat_checked_at[:19].replace("T", " ") + " UTC" if user.last_chat_checked_at else "never"
    lines = [
        f"👤 <b>{escape(user.display_name)}</b>",
        f"• Auth status: <b>{escape(user.auth_status)}</b>",
        f"• Internist chat seek: <b>{'ON (seeking)' if user.chat_internist_enabled else 'OFF (paused)'}</b>",
        f"• Notify every check: <b>{'YES' if user.always_notify_every_check else 'changes only'}</b> | "
        f"Working hours only: <b>{'YES' if user.working_hours_only else '24/7'}</b>",
        f"• Medicover hours: {escape(_format_working_hours_status())}",
        f"• Last chat state: <b>{escape(_format_user_chat_badge(user))}</b>",
        f"• Last checked: <code>{escape(last_checked)}</code>",
        f"• Next check: <code>{escape(_format_next_check(user))}</code>",
        f"• Keyword: <code>{escape(user.chat_channel_keyword)}</code> | Poll: <b>{escape(_format_poll_schedule(user))}</b>",
        f"• Appointment watches: <b>{watch_count}</b>",
    ]
    if user.last_auth_error:
        lines.append(f"• Auth note: <i>{escape(user.last_auth_error)}</i>")
    return "\n".join(lines)


def _format_chat_check_result(res: ChatCheckResult) -> str:
    if res.deferred:
        return f"⏸ <b>{escape(res.user.display_name)}</b>: {escape(res.error or 'Skipped/deferred')}"
    if not res.ok:
        return f"❌ <b>{escape(res.user.display_name)}</b>: {escape(res.error or 'Error')}"

    lines = [
        f"👤 <b>{escape(res.user.display_name)}</b> — "
        + ("🟢 <b>Internist Chat OPEN!</b>" if res.is_open else "⚪ Internist Chat closed")
    ]
    if res.matched_channels:
        for ch in res.matched_channels:
            ewt = f" (~{ch.ewt_in_minutes} min)" if ch.ewt_in_minutes is not None else ""
            state = "🟢 OPEN" if ch.is_available else "⚪ closed"
            lines.append(f"  • {escape(ch.title)}: {state}{escape(ewt)}")
            if ch.availability_text:
                lines.append(f"    <i>{escape(ch.availability_text)}</i>")
    else:
        lines.append(
            f"  • No channel matched keyword <code>{escape(res.user.chat_channel_keyword)}</code>."
        )
        if res.all_channels:
            lines.append("  • Discovered channels:")
            for ch in res.all_channels[:8]:
                tag = "video" if ch.is_video else ch.source
                state = "OPEN" if ch.is_available else "closed"
                lines.append(f"    - {escape(ch.title)} [{escape(tag)}]: {state}")
    return "\n".join(lines)


def _normalize_filter_items(raw_items: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not isinstance(raw_items, list):
        return out
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        item_id = item.get("id")
        item_name = item.get("value") or item.get("name") or item.get("text")
        if item_id is not None and item_name:
            out.append({"id": str(item_id), "name": str(item_name).strip()})
    return out


async def register_bot_commands(bot: Bot) -> None:
    try:
        await bot.set_my_commands(
            [
                BotCommand(command="start", description="Open main dashboard"),
                BotCommand(command="chat", description="Start/stop Internist chat seeking"),
                BotCommand(command="adduser", description="Add a Medicover account"),
                BotCommand(command="users", description="Manage accounts & settings"),
                BotCommand(command="appointments", description="Manage appointment watches"),
                BotCommand(command="check", description="Run live check now"),
                BotCommand(command="status", description="Show monitor & channel status"),
                BotCommand(command="cancel", description="Cancel active wizard or 2FA prompt"),
            ]
        )
    except Exception as exc:
        logger.warning("Could not set bot commands: %s", exc)


def build_dispatcher(db: Database, monitor: MonitorService, settings: Settings) -> Dispatcher:
    dp = Dispatcher(storage=MemoryStorage())
    router = Router()

    middleware = AccessControlMiddleware(db, settings)
    router.message.middleware(middleware)
    router.callback_query.middleware(middleware)

    async def _run_background_user_check(user_id: int, chat_id: int, bot: Bot, label: str) -> None:
        try:
            res = await monitor.check_user_internist_chat(user_id, manual=True)
            await monitor.sync_state_now()
            await bot.send_message(
                chat_id=chat_id,
                text=_format_chat_check_result(res),
                parse_mode="HTML",
                disable_web_page_preview=True,
            )
        except Exception as exc:
            logger.exception("Background check failed for user %s", user_id)
            await bot.send_message(
                chat_id=chat_id,
                text=f"❌ Check failed for <b>{escape(label)}</b>: {escape(str(exc))}",
                parse_mode="HTML",
            )

    # --- /cancel (highest command priority) ---

    @router.message(StateFilter("*"), Command("cancel"))
    async def cmd_cancel(message: Message, state: FSMContext) -> None:
        had_state = (await state.get_state()) is not None
        await state.clear()
        had_mfa = monitor.cancel_mfa(message.chat.id)
        if had_state or had_mfa:
            await message.answer("❌ Cancelled active operation.", reply_markup=main_menu_keyboard())
        else:
            await message.answer("Nothing active to cancel.", reply_markup=main_menu_keyboard())

    # --- Priority 2FA code capture ---

    @router.message(StateFilter("*"), F.text & ~F.text.startswith("/"), lambda msg: monitor.has_pending_mfa(msg.chat.id))
    async def handle_pending_mfa_text(message: Message) -> None:
        text = (message.text or "").strip()
        if re.match(r"^\d{6}$", text):
            monitor.submit_mfa_code(message.chat.id, text)
            await message.answer("✅ 2FA code submitted! Completing authentication…")
        else:
            await message.answer(
                "🔐 Please reply with the <b>6-digit</b> Medicover verification code (or send /cancel).",
                parse_mode="HTML",
            )

    # --- Dashboard & Menu ---

    async def _render_dashboard(target: Message | CallbackQuery) -> None:
        users = await db.list_users()
        watches = await db.list_watches()
        await _safe_edit_or_send(
            target,
            _format_dashboard_text(users, len(watches)),
            reply_markup=main_menu_keyboard(),
        )

    @router.message(Command("start", "menu"))
    async def cmd_start(message: Message, state: FSMContext) -> None:
        await state.clear()
        claimed_now = False
        if await db.get_owner_chat_id() is None:
            await db.set_owner_chat_id(message.chat.id)
            await monitor.sync_state_now()
            claimed_now = True
            logger.info("Claimed owner_chat_id=%s via /start", message.chat.id)

        await _render_dashboard(message)

        if claimed_now:
            users = await db.list_users()
            if any(u.chat_internist_enabled for u in users):
                await message.answer(
                    "👋 Ownership registered! Running initial check for configured Medicover accounts…"
                )
                asyncio.create_task(monitor.run_due_checks())

    @router.callback_query(F.data == "menu")
    async def cb_menu(callback: CallbackQuery, state: FSMContext) -> None:
        await state.clear()
        await _render_dashboard(callback)

    # --- Quick Chat Start/Stop ---

    async def _render_chat_menu(target: Message | CallbackQuery) -> None:
        users = await db.list_users()
        if not users:
            await _safe_edit_or_send(
                target,
                "💬 <b>Internist Chat Seeking</b>\n\nNo users added yet. Add one with /adduser.",
                reply_markup=main_menu_keyboard(),
            )
            return
        lines = ["💬 <b>Internist Chat Seeking (online24.medicover.pl/telemedicine)</b>", ""]
        for u in users:
            lines.append(f"• <b>{escape(u.display_name)}</b>: {escape(_format_user_chat_badge(u))}")
        lines.append("\nTap an account below to <b>Start</b> or <b>Stop</b> seeking:")
        await _safe_edit_or_send(
            target,
            "\n".join(lines),
            reply_markup=chat_quick_toggle_keyboard(users),
        )

    @router.message(Command("chat"))
    async def cmd_chat(message: Message) -> None:
        await _render_chat_menu(message)

    @router.callback_query(F.data == "chat_menu")
    async def cb_chat_menu(callback: CallbackQuery) -> None:
        await _render_chat_menu(callback)

    @router.callback_query(F.data.startswith("chat_qtoggle:"))
    async def cb_chat_qtoggle(callback: CallbackQuery) -> None:
        _, uid_str, target_str = callback.data.split(":", 2)
        uid = int(uid_str)
        enabled = target_str == "1"
        user = await db.update_user_chat_settings(uid, chat_internist_enabled=enabled)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        if enabled and user.auth_status in ("mfa_required", "error"):
            await db.update_user_tokens(
                user.id,
                refresh_token=user.refresh_token,
                access_token=user.access_token,
                token_expires_at=user.token_expires_at,
                auth_status="pending",
                last_auth_error=None,
            )
        await monitor.sync_state_now()
        await _render_chat_menu(callback)
        if enabled and callback.message:
            asyncio.create_task(
                _run_background_user_check(user.id, callback.message.chat.id, callback.bot, user.display_name)
            )

    @router.callback_query(F.data.startswith("chat_toggle:"))
    async def cb_chat_toggle(callback: CallbackQuery) -> None:
        _, uid_str, target_str = callback.data.split(":", 2)
        uid = int(uid_str)
        enabled = target_str == "1"
        user = await db.update_user_chat_settings(uid, chat_internist_enabled=enabled)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        if enabled and user.auth_status in ("mfa_required", "error"):
            user = await db.update_user_tokens(
                user.id,
                refresh_token=user.refresh_token,
                access_token=user.access_token,
                token_expires_at=user.token_expires_at,
                auth_status="pending",
                last_auth_error=None,
            ) or user
        await monitor.sync_state_now()
        watches = await db.list_watches(user_id=user.id)
        await _safe_edit_or_send(
            callback,
            _format_user_panel_text(user, len(watches)),
            reply_markup=user_panel_keyboard(user),
        )
        if enabled and callback.message:
            asyncio.create_task(
                _run_background_user_check(user.id, callback.message.chat.id, callback.bot, user.display_name)
            )

    # --- Users List & Panel ---

    async def _render_users_list(target: Message | CallbackQuery) -> None:
        users = await db.list_users()
        text = "👥 <b>Medicover Accounts</b>\nSelect an account to start/stop Internist chat, configure settings, or add appointment watches:"
        await _safe_edit_or_send(target, text, reply_markup=users_list_keyboard(users))

    @router.message(Command("users"))
    async def cmd_users(message: Message) -> None:
        await _render_users_list(message)

    @router.callback_query(F.data == "users")
    async def cb_users(callback: CallbackQuery) -> None:
        await _render_users_list(callback)

    @router.callback_query(F.data.startswith("user:"))
    async def cb_user_panel(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        watches = await db.list_watches(user_id=uid)
        await _safe_edit_or_send(
            callback,
            _format_user_panel_text(user, len(watches)),
            reply_markup=user_panel_keyboard(user),
        )

    @router.callback_query(F.data.startswith("user_check:"))
    async def cb_user_check(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        await callback.answer("Checking Medicover now…")
        if callback.message:
            asyncio.create_task(
                _run_background_user_check(user.id, callback.message.chat.id, callback.bot, user.display_name)
            )

    @router.callback_query(F.data.startswith("user_reauth:"))
    async def cb_user_reauth(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        await callback.answer("Starting fresh login…")
        if callback.message:
            chat_id = callback.message.chat.id
            bot = callback.bot

            async def _do_reauth() -> None:
                try:
                    updated = await monitor.authenticate_user(uid, force_fresh_login=True)
                    await bot.send_message(
                        chat_id=chat_id,
                        text=f"✅ Authenticated <b>{escape(updated.display_name)}</b> and saved trusted device.",
                        parse_mode="HTML",
                    )
                except Exception as exc:
                    await bot.send_message(
                        chat_id=chat_id,
                        text=f"❌ Authentication failed for <b>{escape(user.display_name)}</b>: {escape(str(exc))}",
                        parse_mode="HTML",
                    )

            asyncio.create_task(_do_reauth())

    # --- Per-User Settings ---

    @router.callback_query(F.data.startswith("user_settings:"))
    async def cb_user_settings(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_poll:"))
    async def cb_uset_poll(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        try:
            idx = POLL_INTERVAL_STEPS.index(user.chat_poll_interval_seconds)
            next_val = POLL_INTERVAL_STEPS[(idx + 1) % len(POLL_INTERVAL_STEPS)]
        except ValueError:
            next_val = 300
        user = await db.update_user_chat_settings(uid, chat_poll_interval_seconds=next_val)
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_jitter:"))
    async def cb_uset_jitter(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        try:
            idx = JITTER_STEPS.index(user.chat_poll_jitter_seconds)
            next_val = JITTER_STEPS[(idx + 1) % len(JITTER_STEPS)]
        except ValueError:
            next_val = 180
        user = await db.update_user_chat_settings(uid, chat_poll_jitter_seconds=next_val)
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_always:"))
    async def cb_uset_always(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        user = await db.update_user_chat_settings(
            uid,
            always_notify_every_check=not user.always_notify_every_check,
        )
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_wh:"))
    async def cb_uset_wh(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        user = await db.update_user_chat_settings(
            uid,
            working_hours_only=not user.working_hours_only,
        )
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_cd:"))
    async def cb_uset_cd(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        try:
            idx = COOLDOWN_STEPS.index(user.chat_notify_cooldown_minutes)
            next_val = COOLDOWN_STEPS[(idx + 1) % len(COOLDOWN_STEPS)]
        except ValueError:
            next_val = 10
        user = await db.update_user_chat_settings(uid, chat_notify_cooldown_minutes=next_val)
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_rep:"))
    async def cb_uset_rep(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        user = await db.update_user_chat_settings(uid, repeat_while_open=not user.repeat_while_open)
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_cls:"))
    async def cb_uset_cls(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        user = await db.update_user_chat_settings(uid, notify_on_close=not user.notify_on_close)
        await monitor.sync_state_now()
        assert user is not None
        await _safe_edit_or_send(
            callback,
            f"⚙️ <b>Settings for {escape(user.display_name)}</b>",
            reply_markup=user_settings_keyboard(user),
        )

    @router.callback_query(F.data.startswith("uset_kw:"))
    async def cb_uset_kw(callback: CallbackQuery, state: FSMContext) -> None:
        uid = int(callback.data.split(":", 1)[1])
        await state.set_state(EditUserStates.waiting_keyword)
        await state.update_data(edit_user_id=uid)
        await callback.answer()
        if callback.message:
            await callback.message.answer(
                "🏷 Send the new channel keyword (default: <code>internist</code>, or e.g. <code>pediatrician</code>), or /cancel.",
                parse_mode="HTML",
            )

    @router.message(EditUserStates.waiting_keyword)
    async def msg_edit_keyword(message: Message, state: FSMContext) -> None:
        data = await state.get_data()
        uid = int(data["edit_user_id"])
        kw = (message.text or "").strip()
        if not kw:
            await message.answer("Please enter a non-empty keyword or /cancel.")
            return
        user = await db.update_user_chat_settings(uid, chat_channel_keyword=kw)
        await state.clear()
        await monitor.sync_state_now()
        if user:
            await message.answer(
                f"✅ Channel keyword updated to <code>{escape(user.chat_channel_keyword)}</code>.",
                parse_mode="HTML",
                reply_markup=user_settings_keyboard(user),
            )

    @router.callback_query(F.data.startswith("uset_lbl:"))
    async def cb_uset_lbl(callback: CallbackQuery, state: FSMContext) -> None:
        uid = int(callback.data.split(":", 1)[1])
        await state.set_state(EditUserStates.waiting_label)
        await state.update_data(edit_user_id=uid)
        await callback.answer()
        if callback.message:
            await callback.message.answer("✏️ Send the new friendly label for this account (or /cancel):")

    @router.message(EditUserStates.waiting_label)
    async def msg_edit_label(message: Message, state: FSMContext) -> None:
        data = await state.get_data()
        uid = int(data["edit_user_id"])
        label = (message.text or "").strip()
        if not label:
            await message.answer("Please enter a non-empty label or /cancel.")
            return
        user = await db.update_user_chat_settings(uid, label=label)
        await state.clear()
        await monitor.sync_state_now()
        if user:
            await message.answer(
                f"✅ Label updated to <b>{escape(user.label)}</b>.",
                parse_mode="HTML",
                reply_markup=user_settings_keyboard(user),
            )

    # --- Delete User ---

    @router.callback_query(F.data.startswith("user_del_ask:"))
    async def cb_user_del_ask(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        await _safe_edit_or_send(
            callback,
            f"⚠️ Delete account <b>{escape(user.display_name)}</b> and all its appointment watches?",
            reply_markup=confirm_delete_user_keyboard(uid),
        )

    @router.callback_query(F.data.startswith("user_del_yes:"))
    async def cb_user_del_yes(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        monitor.invalidate_client(uid)
        deleted = await db.delete_user(uid)
        await monitor.sync_state_now()
        if deleted:
            await callback.answer("Deleted account")
        await _render_users_list(callback)

    # --- Add User (shorthand & wizard) ---

    async def _save_and_verify_user(
        *,
        chat_id: int,
        bot: Bot,
        username: str,
        password: str,
        label: str,
        seek_internist: bool,
    ) -> MedicoverUser:
        register_secret_for_redaction(password)
        user = await db.upsert_user(
            username=username,
            password=password,
            label=label,
            user_agent=pick_user_agent(),
            chat_internist_enabled=seek_internist,
            chat_poll_interval_seconds=settings.default_chat_poll_interval_seconds,
        )
        monitor.invalidate_client(user.id)
        await monitor.sync_state_now()
        watches = await db.list_watches(user_id=user.id)
        await bot.send_message(
            chat_id=chat_id,
            text=(
                f"✅ Saved Medicover account <b>{escape(user.display_name)}</b>\n"
                f"Internist chat seeking: <b>{'ON' if seek_internist else 'OFF'}</b>\n"
                "Verifying login with Medicover…"
            ),
            parse_mode="HTML",
            reply_markup=user_panel_keyboard(user),
        )
        asyncio.create_task(
            _run_background_user_check(user.id, chat_id, bot, user.display_name)
        )
        _ = watches
        return user

    @router.message(Command("adduser"))
    async def cmd_adduser(message: Message, state: FSMContext) -> None:
        raw = (message.text or "").strip()
        parts = raw.split(maxsplit=3)
        if len(parts) >= 3:
            username = parts[1].strip()
            password = parts[2].strip()
            label = parts[3].strip() if len(parts) >= 4 else username
            register_secret_for_redaction(password)
            try:
                await message.delete()
            except Exception:
                pass
            await state.clear()
            await _save_and_verify_user(
                chat_id=message.chat.id,
                bot=message.bot,
                username=username,
                password=password,
                label=label,
                seek_internist=True,
            )
            return

        await state.set_state(AddUserStates.waiting_username)
        await message.answer(
            "➕ <b>Add Medicover Account</b>\n\n"
            "Step 1/4: Enter the Medicover card number / username (or /cancel).\n"
            "<i>Tip: you can also run</i> <code>/adduser CARD_NUMBER PASSWORD Label</code>",
            parse_mode="HTML",
        )

    @router.callback_query(F.data == "add_user")
    async def cb_add_user(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(AddUserStates.waiting_username)
        await callback.answer()
        if callback.message:
            await callback.message.answer(
                "➕ <b>Add Medicover Account</b>\n\n"
                "Step 1/4: Enter the Medicover card number / username (or /cancel):",
                parse_mode="HTML",
            )

    @router.message(AddUserStates.waiting_username)
    async def msg_adduser_username(message: Message, state: FSMContext) -> None:
        username = (message.text or "").strip()
        if not username or " " in username:
            await message.answer("Please enter a valid card number/username without spaces (or /cancel).")
            return
        await state.update_data(username=username)
        await state.set_state(AddUserStates.waiting_password)
        await message.answer(
            "Step 2/4: Enter the Medicover password.\n"
            "<i>(I will delete your password message automatically after reading it.)</i>",
            parse_mode="HTML",
        )

    @router.message(AddUserStates.waiting_password)
    async def msg_adduser_password(message: Message, state: FSMContext) -> None:
        password = (message.text or "").strip()
        register_secret_for_redaction(password)
        try:
            await message.delete()
        except Exception:
            pass
        if not password:
            await message.answer("Password cannot be empty. Please re-enter (or /cancel).")
            return
        await state.update_data(password=password)
        await state.set_state(AddUserStates.waiting_label)
        await message.answer(
            "Step 3/4: Enter a display label for this account (e.g. <code>Anton</code>), or tap Skip:",
            parse_mode="HTML",
            reply_markup=adduser_skip_label_keyboard(),
        )

    @router.callback_query(AddUserStates.waiting_label, F.data == "adduser_skip_lbl")
    async def cb_adduser_skip_label(callback: CallbackQuery, state: FSMContext) -> None:
        data = await state.get_data()
        await state.update_data(label=data["username"])
        await state.set_state(AddUserStates.waiting_seek_choice)
        await _safe_edit_or_send(
            callback,
            "Step 4/4: Start seeking <b>Chat with an Internist</b> immediately?",
            reply_markup=adduser_seek_choice_keyboard(),
        )

    @router.message(AddUserStates.waiting_label)
    async def msg_adduser_label(message: Message, state: FSMContext) -> None:
        label = (message.text or "").strip()
        data = await state.get_data()
        await state.update_data(label=label or data["username"])
        await state.set_state(AddUserStates.waiting_seek_choice)
        await message.answer(
            "Step 4/4: Start seeking <b>Chat with an Internist</b> immediately?",
            parse_mode="HTML",
            reply_markup=adduser_seek_choice_keyboard(),
        )

    @router.callback_query(AddUserStates.waiting_seek_choice, F.data.startswith("adduser_seek:"))
    async def cb_adduser_seek(callback: CallbackQuery, state: FSMContext) -> None:
        seek = callback.data.endswith(":1")
        data = await state.get_data()
        await state.clear()
        await callback.answer()
        if callback.message:
            await _save_and_verify_user(
                chat_id=callback.message.chat.id,
                bot=callback.bot,
                username=data["username"],
                password=data["password"],
                label=data.get("label") or data["username"],
                seek_internist=seek,
            )

    # --- Appointment Watches ---

    async def _render_appointments_overview(target: Message | CallbackQuery) -> None:
        users = await db.list_users()
        watches = await db.list_watches()
        lines = ["📅 <b>Appointment Watches</b>", ""]
        if not watches:
            lines.append("No appointment watches yet. Choose an account below to create one.")
        else:
            users_by_id = {u.id: u for u in users}
            for w in watches:
                owner = users_by_id.get(w.user_id)
                owner_name = owner.display_name if owner else f"User #{w.user_id}"
                status = "▶️ Active" if w.enabled else "⏸ Paused"
                lines.append(
                    f"• <b>{escape(w.name)}</b> [{status}]\n"
                    f"  Account: {escape(owner_name)} | {escape(w.region_name)} — {escape(w.specialty_name)}"
                    + (f" @ {escape(w.clinic_name)}" if w.clinic_name else "")
                )
        await _safe_edit_or_send(
            target,
            "\n".join(lines),
            reply_markup=appointments_overview_keyboard(users, watches),
        )

    @router.message(Command("appointments"))
    async def cmd_appointments(message: Message) -> None:
        await _render_appointments_overview(message)

    @router.callback_query(F.data == "appts")
    async def cb_appts(callback: CallbackQuery, state: FSMContext) -> None:
        await state.clear()
        await _render_appointments_overview(callback)

    @router.callback_query(F.data.startswith("user_watches:"))
    async def cb_user_watches(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        watches = await db.list_watches(user_id=uid)
        lines = [f"📅 <b>Appointment Watches for {escape(user.display_name)}</b>", ""]
        if not watches:
            lines.append("No watches yet. Tap <b>➕ Add Appointment Watch</b> below.")
        else:
            for w in watches:
                state_str = "▶️ Active" if w.enabled else "⏸ Paused"
                lines.append(
                    f"• <b>{escape(w.name)}</b> ({state_str})\n"
                    f"  {escape(w.region_name)} | {escape(w.specialty_name)}"
                    + (f" @ {escape(w.clinic_name)}" if w.clinic_name else "")
                    + f" — last slots: {w.last_found_count}"
                )
        await _safe_edit_or_send(
            callback,
            "\n".join(lines),
            reply_markup=user_watches_keyboard(uid, watches),
        )

    @router.callback_query(F.data.startswith("watch_toggle:"))
    async def cb_watch_toggle(callback: CallbackQuery) -> None:
        _, wid_str, target_str = callback.data.split(":", 2)
        wid = int(wid_str)
        enabled = target_str == "1"
        watch = await db.toggle_watch(wid, enabled)
        if watch is None:
            await callback.answer("Watch not found", show_alert=True)
            return
        await monitor.sync_state_now()
        await _render_appointments_overview(callback)

    @router.callback_query(F.data.startswith("watch_del:"))
    async def cb_watch_del(callback: CallbackQuery) -> None:
        wid = int(callback.data.split(":", 1)[1])
        await db.delete_watch(wid)
        await monitor.sync_state_now()
        await callback.answer("Watch deleted")
        await _render_appointments_overview(callback)

    @router.callback_query(F.data.startswith("watch_check_user:"))
    async def cb_watch_check_user(callback: CallbackQuery) -> None:
        uid = int(callback.data.split(":", 1)[1])
        watches = await db.list_watches(user_id=uid)
        await callback.answer("Checking watches…")
        if not callback.message:
            return
        if not watches:
            await callback.message.answer("No appointment watches configured for this account.")
            return
        lines = []
        for w in watches:
            res = await monitor.check_watch(w.id, manual=True)
            if res.ok:
                lines.append(f"• <b>{escape(w.name)}</b>: {len(res.slots)} slot(s) found")
            else:
                lines.append(f"• <b>{escape(w.name)}</b>: ❌ {escape(res.error or 'Error')}")
        await monitor.sync_state_now()
        await callback.message.answer("\n".join(lines), parse_mode="HTML")

    @router.callback_query(F.data.startswith("watch_add:"))
    async def cb_watch_add(callback: CallbackQuery, state: FSMContext) -> None:
        uid = int(callback.data.split(":", 1)[1])
        user = await db.get_user(uid)
        if user is None:
            await callback.answer("User not found", show_alert=True)
            return
        await callback.answer("Loading Medicover regions…")
        try:
            client = monitor.get_client(user)
            filters = await client.get_initial_filters(allow_login=True, allow_interactive_mfa=True)
            regions = _normalize_filter_items(filters.get("regions"))
        except Exception as exc:
            await _safe_edit_or_send(
                callback,
                f"❌ Could not load Medicover regions for <b>{escape(user.display_name)}</b>: {escape(str(exc))}",
                reply_markup=user_panel_keyboard(user),
            )
            return
        if not regions:
            await _safe_edit_or_send(
                callback,
                "No regions returned by Medicover.",
                reply_markup=user_panel_keyboard(user),
            )
            return
        await state.set_state(AddWatchStates.choosing_region)
        await state.update_data(watch_user_id=uid, regions=regions)
        await _safe_edit_or_send(
            callback,
            f"📅 <b>Add Watch for {escape(user.display_name)}</b>\n\nStep 1/4: Select a Region:",
            reply_markup=paged_items_keyboard(regions, prefix="wreg", page=0),
        )

    @router.callback_query(AddWatchStates.choosing_region, F.data.startswith("wreg_pg:"))
    async def cb_wreg_page(callback: CallbackQuery, state: FSMContext) -> None:
        page = int(callback.data.split(":", 1)[1])
        data = await state.get_data()
        await _safe_edit_or_send(
            callback,
            "Step 1/4: Select a Region:",
            reply_markup=paged_items_keyboard(data["regions"], prefix="wreg", page=page),
        )

    @router.callback_query(AddWatchStates.choosing_region, F.data.startswith("wreg:"))
    async def cb_wreg_pick(callback: CallbackQuery, state: FSMContext) -> None:
        region_id = int(callback.data.split(":", 1)[1])
        data = await state.get_data()
        regions = data["regions"]
        region_name = next((r["name"] for r in regions if r["id"] == str(region_id)), str(region_id))
        uid = int(data["watch_user_id"])
        user = await db.get_user(uid)
        if user is None:
            await state.clear()
            await callback.answer("User not found", show_alert=True)
            return

        await callback.answer("Loading specialties…")
        try:
            client = monitor.get_client(user)
            filters = await client.get_filters(region_id=region_id, allow_login=True, allow_interactive_mfa=True)
            specialties = _normalize_filter_items(filters.get("specialties"))
        except Exception as exc:
            await state.clear()
            await _safe_edit_or_send(
                callback,
                f"❌ Failed loading specialties: {escape(str(exc))}",
                reply_markup=user_panel_keyboard(user),
            )
            return

        await state.set_state(AddWatchStates.choosing_specialty)
        await state.update_data(region_id=region_id, region_name=region_name, specialties=specialties)
        await _safe_edit_or_send(
            callback,
            f"📅 Region: <b>{escape(region_name)}</b>\n\n"
            "Step 2/4: Select a Specialty (or send text to search, e.g. <code>internist</code>):",
            reply_markup=paged_items_keyboard(specialties, prefix="wspec", page=0),
        )

    @router.callback_query(AddWatchStates.choosing_specialty, F.data.startswith("wspec_pg:"))
    async def cb_wspec_page(callback: CallbackQuery, state: FSMContext) -> None:
        page = int(callback.data.split(":", 1)[1])
        data = await state.get_data()
        items = data.get("filtered_specialties") or data["specialties"]
        await _safe_edit_or_send(
            callback,
            f"📅 Region: <b>{escape(data['region_name'])}</b>\n\nStep 2/4: Select a Specialty:",
            reply_markup=paged_items_keyboard(items, prefix="wspec", page=page),
        )

    @router.message(AddWatchStates.choosing_specialty)
    async def msg_wspec_search(message: Message, state: FSMContext) -> None:
        query = (message.text or "").strip().lower()
        data = await state.get_data()
        filtered = [s for s in data["specialties"] if query in s["name"].lower()]
        if not filtered:
            await message.answer("No specialties matched that text; try another word or tap from the list.")
            return
        await state.update_data(filtered_specialties=filtered)
        await message.answer(
            f"Matching specialties ({len(filtered)}):",
            reply_markup=paged_items_keyboard(filtered, prefix="wspec", page=0),
        )

    @router.callback_query(AddWatchStates.choosing_specialty, F.data.startswith("wspec:"))
    async def cb_wspec_pick(callback: CallbackQuery, state: FSMContext) -> None:
        spec_id = int(callback.data.split(":", 1)[1])
        data = await state.get_data()
        spec_name = next((s["name"] for s in data["specialties"] if s["id"] == str(spec_id)), str(spec_id))
        uid = int(data["watch_user_id"])
        user = await db.get_user(uid)
        if user is None:
            await state.clear()
            return

        await callback.answer("Loading clinics…")
        clinics: list[dict[str, str]] = []
        try:
            client = monitor.get_client(user)
            filters = await client.get_filters(
                region_id=int(data["region_id"]),
                specialty_id=spec_id,
                allow_login=True,
                allow_interactive_mfa=True,
            )
            clinics = _normalize_filter_items(filters.get("clinics"))
        except Exception as exc:
            logger.debug("Clinics lookup skipped (%s)", exc)

        await state.set_state(AddWatchStates.choosing_clinic)
        await state.update_data(specialty_id=spec_id, specialty_name=spec_name, clinics=clinics)
        await _safe_edit_or_send(
            callback,
            f"📅 <b>{escape(data['region_name'])}</b> → <b>{escape(spec_name)}</b>\n\n"
            "Step 3/4: Select a Clinic (or Any clinic):",
            reply_markup=paged_items_keyboard(
                clinics,
                prefix="wclinic",
                page=0,
                extra_top_buttons=[("🏥 Any clinic", "wclinic:any")],
            ),
        )

    @router.callback_query(AddWatchStates.choosing_clinic, F.data.startswith("wclinic_pg:"))
    async def cb_wclinic_page(callback: CallbackQuery, state: FSMContext) -> None:
        page = int(callback.data.split(":", 1)[1])
        data = await state.get_data()
        await _safe_edit_or_send(
            callback,
            "Step 3/4: Select a Clinic:",
            reply_markup=paged_items_keyboard(
                data["clinics"],
                prefix="wclinic",
                page=page,
                extra_top_buttons=[("🏥 Any clinic", "wclinic:any")],
            ),
        )

    @router.callback_query(AddWatchStates.choosing_clinic, F.data.startswith("wclinic:"))
    async def cb_wclinic_pick(callback: CallbackQuery, state: FSMContext) -> None:
        val = callback.data.split(":", 1)[1]
        data = await state.get_data()
        if val == "any":
            clinic_id = None
            clinic_name = None
        else:
            clinic_id = int(val)
            clinic_name = next((c["name"] for c in data["clinics"] if c["id"] == val), val)
        await state.update_data(clinic_id=clinic_id, clinic_name=clinic_name)
        await state.set_state(AddWatchStates.waiting_dates)
        await _safe_edit_or_send(
            callback,
            "Step 4/4: Choose date window or reply with <code>YYYY-MM-DD YYYY-MM-DD</code>:",
            reply_markup=watch_dates_keyboard(),
        )

    async def _finalize_watch(
        *,
        chat_id: int,
        bot: Bot,
        state: FSMContext,
        date_from: str | None,
        date_to: str | None,
    ) -> None:
        data = await state.get_data()
        await state.clear()
        uid = int(data["watch_user_id"])
        spec_name = data["specialty_name"]
        clinic_name = data.get("clinic_name")
        watch_name = f"{spec_name} ({clinic_name})" if clinic_name else spec_name
        watch = await db.create_watch(
            user_id=uid,
            name=watch_name,
            region_id=int(data["region_id"]),
            region_name=data["region_name"],
            specialty_id=int(data["specialty_id"]),
            specialty_name=spec_name,
            clinic_id=data.get("clinic_id"),
            clinic_name=clinic_name,
            date_from=date_from,
            date_to=date_to,
            poll_interval_seconds=settings.default_appointment_poll_interval_seconds,
        )
        await monitor.sync_state_now()
        res = await monitor.check_watch(watch.id, manual=True)
        await monitor.sync_state_now()
        await bot.send_message(
            chat_id=chat_id,
            text=(
                f"✅ Created appointment watch <b>{escape(watch.name)}</b>\n"
                f"Initial check: <b>{len(res.slots)} slot(s)</b> found."
                + (f"\nNote: {escape(res.error)}" if res.error else "")
            ),
            parse_mode="HTML",
            reply_markup=main_menu_keyboard(),
        )

    @router.callback_query(AddWatchStates.waiting_dates, F.data == "w_dates_default")
    async def cb_wdates_default(callback: CallbackQuery, state: FSMContext) -> None:
        await callback.answer("Creating watch…")
        if callback.message:
            await _finalize_watch(
                chat_id=callback.message.chat.id,
                bot=callback.bot,
                state=state,
                date_from=None,
                date_to=None,
            )

    @router.message(AddWatchStates.waiting_dates)
    async def msg_wdates(message: Message, state: FSMContext) -> None:
        parts = (message.text or "").strip().split()
        if len(parts) not in (1, 2) or not all(re.match(r"^\d{4}-\d{2}-\d{2}$", p) for p in parts):
            await message.answer("Please send <code>YYYY-MM-DD</code> or <code>YYYY-MM-DD YYYY-MM-DD</code>, or tap the button above.", parse_mode="HTML")
            return
        date_from = parts[0]
        date_to = parts[1] if len(parts) == 2 else None
        await _finalize_watch(
            chat_id=message.chat.id,
            bot=message.bot,
            state=state,
            date_from=date_from,
            date_to=date_to,
        )

    # --- Immediate Check & Status ---

    async def _run_full_check_and_reply(target: Message | CallbackQuery) -> None:
        chat_results, watch_results = await monitor.run_due_checks(force_all=True)
        parts: list[str] = ["🔎 <b>Live Medicover Check Results</b>", ""]
        if not chat_results and not watch_results:
            parts.append("No users configured yet. Add one with /adduser.")
        for cres in chat_results:
            parts.append(_format_chat_check_result(cres))
        if watch_results:
            parts.append("")
            parts.append("<b>Appointment Watches:</b>")
            for wres in watch_results:
                if wres.ok:
                    parts.append(f"• {escape(wres.watch.name)}: {len(wres.slots)} slot(s)")
                else:
                    parts.append(f"• {escape(wres.watch.name)}: ❌ {escape(wres.error or 'Error')}")

        text = "\n".join(parts)[:3900]
        await _safe_edit_or_send(target, text, reply_markup=main_menu_keyboard())

    @router.message(Command("check"))
    async def cmd_check(message: Message) -> None:
        await message.answer("🔎 Running live check across all accounts…")
        await _run_full_check_and_reply(message)

    @router.callback_query(F.data == "check_all")
    async def cb_check_all(callback: CallbackQuery) -> None:
        await callback.answer("Running live check…")
        if callback.message:
            asyncio.create_task(_run_full_check_and_reply(callback.message))

    async def _render_status(target: Message | CallbackQuery) -> None:
        users = await db.list_users()
        watches = await db.list_watches()
        elapsed_min = (datetime.now(timezone.utc) - monitor.stats.started_at).total_seconds() / 60.0
        lines = [
            "📊 <b>Monitor Status</b>",
            f"• Session uptime: <b>{elapsed_min:.1f} min</b>"
            + (f" / {monitor.stats.window_minutes} min window" if monitor.stats.window_minutes else ""),
            f"• Medicover hours: {escape(_format_working_hours_status())}",
            f"• Checks: chat {monitor.stats.chat_checks_ok}/{monitor.stats.total_chat_checks} ok, "
            f"watches {monitor.stats.watch_checks_ok}/{monitor.stats.total_watch_checks} ok",
            f"• Alerts sent this session: chat={monitor.stats.chat_open_alerts}, slots={monitor.stats.slot_alerts}",
            "",
        ]
        for u in users:
            lines.append(f"👤 <b>{escape(u.display_name)}</b> ({escape(u.auth_status)})")
            lines.append(f"   {escape(_format_user_chat_badge(u))}")
            lines.append(f"   Poll: {escape(_format_poll_schedule(u))} | Next: {escape(_format_next_check(u))}")
            if u.last_channels_json:
                try:
                    raw_chs = json.loads(u.last_channels_json)
                    if isinstance(raw_chs, list) and raw_chs:
                        ch_summary = ", ".join(
                            f"{c.get('title')}: {'OPEN' if c.get('is_available') else 'closed'}"
                            for c in raw_chs[:4]
                        )
                        lines.append(f"   Channels: <i>{escape(ch_summary)}</i>")
                except Exception:
                    pass
        if watches:
            lines.append("")
            lines.append(f"📅 Watches configured: <b>{len(watches)}</b>")
        await _safe_edit_or_send(target, "\n".join(lines)[:3900], reply_markup=main_menu_keyboard())

    @router.message(Command("status"))
    async def cmd_status(message: Message) -> None:
        await _render_status(message)

    @router.callback_query(F.data == "status")
    async def cb_status(callback: CallbackQuery) -> None:
        await _render_status(callback)

    dp.include_router(router)
    return dp
