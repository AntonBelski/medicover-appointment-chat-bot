from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from aiogram.types import CallbackQuery, Chat, Message, Update, User
from cryptography.fernet import Fernet

from medicover_bot.config import Settings
from medicover_bot.crypto import StateCipher
from medicover_bot.db import Database
from medicover_bot.main import seed_default_users
from medicover_bot.medicover.client import RateLimitError
from medicover_bot.models import ChatChannel, MedicoverUser
from medicover_bot.services.monitor import (
    MonitorService,
    _is_chat_check_due,
    compute_next_check_at,
    is_medicover_working_hours,
)
from medicover_bot.telegram_bot import build_dispatcher


class DummyBot:
    def __init__(self) -> None:
        self.id = 9228656455
        self.sent_messages: list[dict] = []
        self.deleted_messages: list[tuple[int, int]] = []

    async def send_message(self, chat_id: int, text: str, **kwargs) -> dict:
        self.sent_messages.append({"chat_id": chat_id, "text": text, **kwargs})
        return {"chat_id": chat_id, "text": text}

    async def delete_message(self, chat_id: int, message_id: int) -> bool:
        self.deleted_messages.append((chat_id, message_id))
        return True

    async def __call__(self, method, request_timeout=None):
        name = type(method).__name__
        if name == "SendMessage":
            self.sent_messages.append(
                {
                    "chat_id": method.chat_id,
                    "text": method.text,
                    "reply_markup": method.reply_markup,
                }
            )
            return Message(
                message_id=len(self.sent_messages) + 100,
                date=1700000000,
                chat=Chat(id=method.chat_id, type="private"),
                text=method.text,
            )
        if name == "DeleteMessage":
            self.deleted_messages.append((method.chat_id, method.message_id))
            return True
        if name in ("AnswerCallbackQuery", "EditMessageText"):
            return True
        return True


def _make_settings(tmp_path: Path, allowed: set[int] | None = None) -> Settings:
    return Settings(
        telegram_bot_token="9228656455:TEST_TOKEN_SECRET_1234567890",
        telegram_chat_id=next(iter(allowed)) if allowed else None,
        allowed_chat_ids=allowed or set(),
        state_encryption_key=Fernet.generate_key().decode(),
        database_path=tmp_path / "bot.db",
        encrypted_state_path=tmp_path / "state.enc",
        mfa_timeout_seconds=5,
    )


@pytest.mark.asyncio
async def test_monitor_transitions_and_mfa_broker(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, allowed={777})
    cipher = StateCipher(settings.state_encryption_key)
    db = Database(settings.database_path, cipher)
    await db.init()

    try:
        await db.set_owner_chat_id(777)
        user = await db.upsert_user(
            username="1000001",
            password="pw",
            label="TestUser1",
            chat_internist_enabled=True,
            notify_on_close=True,
            always_notify_every_check=False,
            working_hours_only=False,
        )

        bot = DummyBot()
        current_channels = [
            ChatChannel(
                integration_id="int-1",
                title="Chat with an internist",
                is_available=False,
                ewt_in_minutes=None,
                availability_text="Mon-Fri 7-24",
            )
        ]

        fake_client = AsyncMock()
        fake_client.get_telemedicine_chats = AsyncMock(side_effect=lambda **_kw: list(current_channels))

        monitor = MonitorService(
            db=db,
            settings=settings,
            bot=bot,  # type: ignore[arg-type]
            client_factory=lambda _u, _a: fake_client,
        )

        # 1. Closed initially -> no alert
        res1 = await monitor.check_user_internist_chat(user.id)
        assert res1.ok is True
        assert res1.is_open is False
        assert len(bot.sent_messages) == 0

        # 2. Opens -> sends open alert once
        current_channels[0].is_available = True
        current_channels[0].ewt_in_minutes = 5
        res2 = await monitor.check_user_internist_chat(user.id)
        assert res2.is_open is True
        assert len(bot.sent_messages) == 1
        assert "OPEN" in bot.sent_messages[0]["text"]
        assert "https://online24.medicover.pl/telemedicine" in bot.sent_messages[0]["text"]

        # 3. Still open -> does not spam duplicate alert
        res3 = await monitor.check_user_internist_chat(user.id)
        assert res3.is_open is True
        assert len(bot.sent_messages) == 1

        # 4. Closes -> silent closed notice because notify_on_close=True
        current_channels[0].is_available = False
        res4 = await monitor.check_user_internist_chat(user.id)
        assert res4.is_open is False
        assert len(bot.sent_messages) == 2
        assert "Chat closed" in bot.sent_messages[1]["text"]

        # 5. MFA code broker via Telegram
        async def trigger_mfa() -> str | None:
            return await monitor._mfa_code_provider(user, "Email")

        task = asyncio.create_task(trigger_mfa())
        await asyncio.sleep(0.05)
        assert monitor.has_pending_mfa(777) is True
        assert monitor.submit_mfa_code(777, "112233") is True
        code = await task
        assert code == "112233"
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_telegram_bot_owner_claim_adduser_and_chat_toggle(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, allowed=set())
    cipher = StateCipher(settings.state_encryption_key)
    db = Database(settings.database_path, cipher)
    await db.init()

    try:
        # Seed default user
        varya = await db.upsert_user("1000001", "pw1", "TestUser1", chat_internist_enabled=True)
        bot = DummyBot()
        fake_client = AsyncMock()
        fake_client.get_telemedicine_chats = AsyncMock(
            return_value=[
                ChatChannel(
                    integration_id="int-1",
                    title="Chat with an internist",
                    is_available=False,
                    ewt_in_minutes=None,
                )
            ]
        )
        monitor = MonitorService(
            db=db,
            settings=settings,
            bot=bot,  # type: ignore[arg-type]
            client_factory=lambda _u, _a: fake_client,
        )
        dp = build_dispatcher(db, monitor, settings)

        def _msg_update(update_id: int, chat_id: int, text: str, msg_id: int) -> Update:
            return Update(
                update_id=update_id,
                message=Message(
                    message_id=msg_id,
                    date=1700000000,
                    chat=Chat(id=chat_id, type="private"),
                    from_user=User(id=chat_id, is_bot=False, first_name="User"),
                    text=text,
                ),
            )

        # Unclaimed: non-/start from someone gets prompt
        await dp.feed_update(bot, _msg_update(1, 5001, "/chat", 10))  # type: ignore[arg-type]
        assert "Send /start first" in bot.sent_messages[-1]["text"]

        # /start claims owner 5001
        await dp.feed_update(bot, _msg_update(2, 5001, "/start", 11))  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        assert await db.get_owner_chat_id() == 5001

        # Unauthorized stranger rejected
        await dp.feed_update(bot, _msg_update(3, 9999, "/start", 12))  # type: ignore[arg-type]
        assert "Unauthorized" in bot.sent_messages[-1]["text"]

        # Shorthand /adduser deletes password message and stores encrypted user
        await dp.feed_update(bot, _msg_update(4, 5001, "/adduser 7770001 MySecretPass! Anton", 13))  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        assert (5001, 13) in bot.deleted_messages
        anton = await db.get_user_by_username("7770001")
        assert anton is not None
        assert anton.label == "Anton"
        assert anton.password == "MySecretPass!"
        assert "MySecretPass!" not in bot.sent_messages[-1]["text"]

        # Toggle Internist chat OFF for Varya via callback
        cb_update = Update(
            update_id=5,
            callback_query=CallbackQuery(
                id="cb-1",
                from_user=User(id=5001, is_bot=False, first_name="User"),
                chat_instance="ci-1",
                data=f"chat_toggle:{varya.id}:0",
                message=Message(
                    message_id=14,
                    date=1700000000,
                    chat=Chat(id=5001, type="private"),
                    text="panel",
                ),
            ),
        )
        await dp.feed_update(bot, cb_update)  # type: ignore[arg-type]
        varya_after = await db.get_user(varya.id)
        assert varya_after is not None
        assert varya_after.chat_internist_enabled is False

        # Toggle back ON via /chat quick toggle
        cb_update2 = Update(
            update_id=6,
            callback_query=CallbackQuery(
                id="cb-2",
                from_user=User(id=5001, is_bot=False, first_name="User"),
                chat_instance="ci-1",
                data=f"chat_qtoggle:{varya.id}:1",
                message=Message(
                    message_id=15,
                    date=1700000000,
                    chat=Chat(id=5001, type="private"),
                    text="chat menu",
                ),
            ),
        )
        await dp.feed_update(bot, cb_update2)  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        varya_after2 = await db.get_user(varya.id)
        assert varya_after2 is not None
        assert varya_after2.chat_internist_enabled is True

        # Interactive FSM /adduser wizard + /check + /status
        await dp.feed_update(bot, _msg_update(7, 5001, "/adduser", 16))  # type: ignore[arg-type]
        await dp.feed_update(bot, _msg_update(8, 5001, "8880002", 17))  # type: ignore[arg-type]
        await dp.feed_update(bot, _msg_update(9, 5001, "WizardPass!", 18))  # type: ignore[arg-type]
        assert (5001, 18) in bot.deleted_messages
        await dp.feed_update(bot, _msg_update(10, 5001, "Kasia", 19))  # type: ignore[arg-type]
        cb_seek = Update(
            update_id=11,
            callback_query=CallbackQuery(
                id="cb-seek",
                from_user=User(id=5001, is_bot=False, first_name="User"),
                chat_instance="ci-1",
                data="adduser_seek:0",
                message=Message(
                    message_id=20,
                    date=1700000000,
                    chat=Chat(id=5001, type="private"),
                    text="seek",
                ),
            ),
        )
        await dp.feed_update(bot, cb_seek)  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        kasia = await db.get_user_by_username("8880002")
        assert kasia is not None
        assert kasia.label == "Kasia"
        assert kasia.chat_internist_enabled is False

        await dp.feed_update(bot, _msg_update(12, 5001, "/check", 21))  # type: ignore[arg-type]
        assert "Live Medicover Check Results" in bot.sent_messages[-1]["text"]

        await dp.feed_update(bot, _msg_update(13, 5001, "/status", 22))  # type: ignore[arg-type]
        assert "Monitor Status" in bot.sent_messages[-1]["text"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_seed_default_users_is_idempotent(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, allowed={111})
    settings.default_users_json = (
        '[{"username":"1000001","password":"pw","label":"TestUser1","chat_internist_enabled":true}]'
    )
    cipher = StateCipher(settings.state_encryption_key)
    db = Database(settings.database_path, cipher)
    await db.init()
    try:
        assert await seed_default_users(db, settings) == 2  # 1 user + owner_chat_id
        u = await db.get_user_by_username("1000001")
        assert u is not None
        await db.update_user_chat_settings(u.id, chat_internist_enabled=False)
        # Re-seeding must not overwrite user's toggle!
        assert await seed_default_users(db, settings) == 0
        u_after = await db.get_user(u.id)
        assert u_after is not None
        assert u_after.chat_internist_enabled is False
    finally:
        await db.close()


def test_is_medicover_working_hours_warsaw() -> None:
    # CET in December is UTC+1
    # Monday 2026-12-21
    assert is_medicover_working_hours(datetime(2026, 12, 21, 5, 44, tzinfo=timezone.utc))[0] is False  # 06:44 CET
    assert is_medicover_working_hours(datetime(2026, 12, 21, 5, 45, tzinfo=timezone.utc))[0] is True   # 06:45 CET
    # Tuesday 2026-12-22 post-midnight grace (after Monday 24:00)
    assert is_medicover_working_hours(datetime(2026, 12, 21, 23, 15, tzinfo=timezone.utc))[0] is True  # 00:15 CET
    assert is_medicover_working_hours(datetime(2026, 12, 21, 23, 16, tzinfo=timezone.utc))[0] is False # 00:16 CET
    # Friday 2026-12-25
    assert is_medicover_working_hours(datetime(2026, 12, 25, 22, 59, tzinfo=timezone.utc))[0] is True  # 23:59 CET
    # Saturday 2026-12-26
    assert is_medicover_working_hours(datetime(2026, 12, 26, 6, 44, tzinfo=timezone.utc))[0] is False  # 07:44 CET
    assert is_medicover_working_hours(datetime(2026, 12, 26, 6, 45, tzinfo=timezone.utc))[0] is True   # 07:45 CET
    # Sunday 2026-12-27 post-midnight grace
    assert is_medicover_working_hours(datetime(2026, 12, 26, 23, 15, tzinfo=timezone.utc))[0] is True  # 00:15 CET
    assert is_medicover_working_hours(datetime(2026, 12, 26, 23, 16, tzinfo=timezone.utc))[0] is False # 00:16 CET


@pytest.mark.asyncio
async def test_always_notify_every_check_and_working_hours(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, allowed={777})
    cipher = StateCipher(settings.state_encryption_key)
    db = Database(settings.database_path, cipher)
    await db.init()

    try:
        await db.set_owner_chat_id(777)
        user = await db.upsert_user(
            username="1000001",
            password="pw",
            label="TestUser1",
            chat_internist_enabled=True,
            chat_poll_interval_seconds=300,
            always_notify_every_check=True,
            working_hours_only=True,
        )
        bot = DummyBot()
        state = {"mode": "closed"}

        async def fake_chats(**_kw):
            if state["mode"] == "error":
                raise RuntimeError("Gateway timeout 504")
            return [
                ChatChannel(
                    integration_id="int-1",
                    title="Chat with an internist",
                    is_available=(state["mode"] == "open"),
                    ewt_in_minutes=7 if state["mode"] == "open" else None,
                    availability_text="Mon-Fri 07:00-24:00",
                )
            ]

        fake_client = AsyncMock()
        fake_client.get_telemedicine_chats = AsyncMock(side_effect=fake_chats)
        monitor = MonitorService(
            db=db,
            settings=settings,
            bot=bot,  # type: ignore[arg-type]
            client_factory=lambda _u, _a: fake_client,
        )

        # Outside working hours (Mon 06:30 CET = 05:30 UTC) -> skipped, no message
        with patch("medicover_bot.services.monitor._utc_now", return_value=datetime(2026, 12, 21, 5, 30, tzinfo=timezone.utc)):
            res_off = await monitor.check_user_internist_chat(user.id)
            assert res_off.deferred is True
            assert len(bot.sent_messages) == 0

        # Inside working hours (Mon 09:00 CET = 08:00 UTC) -> closed sends notification every check
        with patch("medicover_bot.services.monitor._utc_now", return_value=datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)):
            await monitor.check_user_internist_chat(user.id)
            assert len(bot.sent_messages) == 1
            assert "NOT AVAILABLE" in bot.sent_messages[-1]["text"]

            await monitor.check_user_internist_chat(user.id)
            assert len(bot.sent_messages) == 2
            assert "NOT AVAILABLE" in bot.sent_messages[-1]["text"]

            # Open sends open alert every check too
            state["mode"] = "open"
            await monitor.check_user_internist_chat(user.id)
            assert len(bot.sent_messages) == 3
            assert "IS OPEN" in bot.sent_messages[-1]["text"]

            await monitor.check_user_internist_chat(user.id)
            assert len(bot.sent_messages) == 4
            assert "IS OPEN" in bot.sent_messages[-1]["text"]

            # Error sends error notification and updates last_chat_checked_at
            state["mode"] = "error"
            res_err = await monitor.check_user_internist_chat(user.id)
            assert res_err.ok is False
            assert len(bot.sent_messages) == 5
            assert "Medicover Check Error" in bot.sent_messages[-1]["text"]
            refreshed = await db.get_user(user.id)
            assert refreshed is not None
            assert refreshed.last_chat_checked_at == "2026-12-21T08:00:00+00:00"
            assert refreshed.next_chat_check_at is not None

            # RateLimitError applies extended backoff
            async def fake_429(**_kw):
                raise RateLimitError(retry_after=90)

            fake_client.get_telemedicine_chats = AsyncMock(side_effect=fake_429)
            res_429 = await monitor.check_user_internist_chat(user.id)
            assert res_429.ok is False
            refreshed_429 = await db.get_user(user.id)
            assert refreshed_429 is not None and refreshed_429.next_chat_check_at is not None
            delta = (
                datetime.fromisoformat(refreshed_429.next_chat_check_at)
                - datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
            ).total_seconds()
            assert delta >= 420  # >= min(300, 90) + 120s extra backoff
    finally:
        await db.close()


def test_random_jitter_schedule_range_and_due_check() -> None:
    now = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
    delays = [compute_next_check_at(now, 300, 180)[1] for _ in range(50)]
    assert all(300 <= d <= 480 for d in delays)
    assert len(set(delays)) > 5

    user = MedicoverUser(
        id=1,
        username="1000001",
        password="pw",
        label="TestUser1",
        device_id="dev",
        user_agent="UA",
        next_chat_check_at="2026-12-21T08:06:30+00:00",
    )
    assert _is_chat_check_due(user, datetime(2026, 12, 21, 8, 5, 0, tzinfo=timezone.utc)) is False
    assert _is_chat_check_due(user, datetime(2026, 12, 21, 8, 6, 30, tzinfo=timezone.utc)) is True
