from __future__ import annotations

import argparse
import asyncio
import logging
import os
import random
import sys
from typing import Optional

from aiogram import Bot
from aiogram.exceptions import TelegramNetworkError, TelegramRetryAfter, TelegramServerError

from medicover_bot.config import Settings, configure_logging, register_secret_for_redaction
from medicover_bot.crypto import StateCipher
from medicover_bot.db import Database
from medicover_bot.git_sync import EncryptedGitStateSync
from medicover_bot.models import parse_default_users_json
from medicover_bot.services.monitor import MonitorService
from medicover_bot.telegram_bot import build_dispatcher, register_bot_commands

logger = logging.getLogger("medicover_bot.main")


async def seed_default_users(db: Database, settings: Settings) -> int:
    """
    Idempotently seed users from DEFAULT_USERS_JSON.
    Only inserts accounts not already present in DB by username so user edits,
    toggles, or removals in Telegram persist across runs.
    """
    entries = parse_default_users_json(settings.default_users_json)
    added = 0
    for entry in entries:
        register_secret_for_redaction(entry["password"])
        existing = await db.get_user_by_username(entry["username"])
        if existing is not None:
            continue
        await db.upsert_user(
            username=entry["username"],
            password=entry["password"],
            label=entry["label"],
            chat_internist_enabled=entry["chat_internist_enabled"],
            chat_channel_keyword=entry["chat_channel_keyword"],
            chat_poll_interval_seconds=entry["chat_poll_interval_seconds"],
            chat_poll_jitter_seconds=entry["chat_poll_jitter_seconds"],
            chat_notify_cooldown_minutes=entry["chat_notify_cooldown_minutes"],
            notify_on_close=entry["notify_on_close"],
            repeat_while_open=entry["repeat_while_open"],
            always_notify_every_check=entry["always_notify_every_check"],
            working_hours_only=entry["working_hours_only"],
        )
        added += 1
        logger.info("Seeded default Medicover user %s (%s)", entry["label"], entry["username"])

    if settings.telegram_chat_id is not None and await db.get_owner_chat_id() is None:
        await db.set_owner_chat_id(settings.telegram_chat_id)
        logger.info("Seeded owner_chat_id=%s from TELEGRAM_CHAT_ID", settings.telegram_chat_id)
        added += 1

    return added


async def drain_pending_telegram_updates(bot: Bot, dp) -> int:
    """Process any queued Telegram commands/callbacks when running in --once mode."""
    processed = 0
    offset: int | None = None
    try:
        while True:
            updates = await bot.get_updates(offset=offset, timeout=1, limit=50)
            if not updates:
                break
            for upd in updates:
                offset = upd.update_id + 1
                try:
                    await dp.feed_update(bot, upd)
                    processed += 1
                except Exception as exc:
                    logger.warning("Failed handling queued update_id=%s: %s", upd.update_id, exc)
        if offset is not None:
            await bot.get_updates(offset=offset, timeout=1, limit=1)
    except Exception as exc:
        logger.warning("Error draining Telegram updates: %s", exc)
    return processed


def _write_github_step_summary(monitor: MonitorService) -> None:
    summary_path = os.getenv("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(monitor.stats.format_markdown_summary())
    except Exception as exc:
        logger.debug("Could not write GITHUB_STEP_SUMMARY: %s", exc)


async def run_once(*, sync_git_db: bool = False) -> None:
    settings = Settings.from_env()
    if not settings.state_encryption_key:
        raise RuntimeError("STATE_ENCRYPTION_KEY must be set.")

    cipher = StateCipher(settings.state_encryption_key)
    git_sync = EncryptedGitStateSync(
        db_path=settings.database_path,
        encrypted_path=settings.encrypted_state_path,
        cipher=cipher,
        enabled=sync_git_db,
    )
    git_sync.restore_state()

    db = Database(settings.database_path, cipher)
    await db.init()

    bot: Bot | None = None
    if settings.telegram_bot_token and settings.telegram_bot_token != "your_telegram_bot_token_here":
        bot = Bot(token=settings.telegram_bot_token)

    monitor = MonitorService(
        db=db,
        settings=settings,
        bot=bot,
        git_sync=git_sync,
        interactive_mfa_enabled=False,
    )
    try:
        seeded = await seed_default_users(db, settings)
        if seeded:
            await git_sync.push_state()

        if bot is not None:
            dp = build_dispatcher(db, monitor, settings)
            handled = await drain_pending_telegram_updates(bot, dp)
            if handled:
                logger.info("Processed %d queued Telegram update(s) in --once mode.", handled)

        await monitor.verify_trusted_auth_all()
        await monitor.run_due_checks()
        await git_sync.push_state()
        _write_github_step_summary(monitor)
        logger.info("One-shot run finished cleanly.")
    finally:
        if bot is not None:
            await bot.session.close()
        await db.close()


async def run_daemon(
    *,
    duration_minutes: Optional[int] = None,
    sync_git_db: bool = False,
) -> None:
    settings = Settings.from_env()
    if not settings.telegram_bot_token or settings.telegram_bot_token == "your_telegram_bot_token_here":
        logger.error("TELEGRAM_BOT_TOKEN is not set.")
        sys.exit(1)
    if not settings.state_encryption_key:
        logger.error("STATE_ENCRYPTION_KEY is not set.")
        sys.exit(1)

    cipher = StateCipher(settings.state_encryption_key)
    git_sync = EncryptedGitStateSync(
        db_path=settings.database_path,
        encrypted_path=settings.encrypted_state_path,
        cipher=cipher,
        enabled=sync_git_db,
    )
    git_sync.restore_state()

    db = Database(settings.database_path, cipher)
    await db.init()

    bot = Bot(token=settings.telegram_bot_token)
    monitor = MonitorService(
        db=db,
        settings=settings,
        bot=bot,
        git_sync=git_sync,
        interactive_mfa_enabled=True,
    )
    monitor.stats.window_minutes = duration_minutes

    seeded = await seed_default_users(db, settings)
    if seeded:
        await git_sync.push_state()

    dp = build_dispatcher(db, monitor, settings)
    await register_bot_commands(bot)

    loop = asyncio.get_running_loop()
    deadline_mono: Optional[float] = (
        loop.time() + duration_minutes * 60
        if (duration_minutes and duration_minutes > 0)
        else None
    )
    stop_requested = False

    async def _monitor_loop() -> None:
        await asyncio.sleep(random.uniform(4.0, 25.0))
        while not stop_requested:
            if deadline_mono is not None and (deadline_mono - loop.time()) < 45:
                break
            try:
                await monitor.run_due_checks()
            except Exception:
                logger.exception("Unhandled error in monitor tick loop")
            sleep_sec = random.uniform(8.0, 14.0)
            slept = 0.0
            while slept < sleep_sec:
                if stop_requested:
                    break
                if deadline_mono is not None and (deadline_mono - loop.time()) < 20:
                    break
                step = min(1.0, sleep_sec - slept)
                await asyncio.sleep(step)
                slept += step

    async def _stop_after_window() -> None:
        nonlocal stop_requested
        if deadline_mono is None:
            return
        remaining = max(1.0, deadline_mono - loop.time())
        await asyncio.sleep(remaining)
        stop_requested = True
        logger.info("Daemon window reached (%s min); stopping polling cleanly…", duration_minutes)
        try:
            await dp.stop_polling()
        except Exception:
            pass

    monitor_task = asyncio.create_task(_monitor_loop())
    stop_timer_task = asyncio.create_task(_stop_after_window()) if deadline_mono is not None else None
    polling_backoff = 5.0

    try:
        while not stop_requested:
            attempt_started = loop.time()
            try:
                await dp.start_polling(
                    bot,
                    handle_signals=False,
                    allowed_updates=dp.resolve_used_update_types(),
                )
                break
            except TelegramRetryAfter as exc:
                if stop_requested:
                    break
                wait_sec = float(exc.retry_after) + 1.0
                if deadline_mono is not None:
                    rem = deadline_mono - loop.time()
                    if rem <= 2.0:
                        break
                    wait_sec = min(wait_sec, rem - 1.0)
                logger.warning("Telegram rate limit during polling; retrying in %.1fs", wait_sec)
                await asyncio.sleep(max(1.0, wait_sec))
            except (TelegramServerError, TelegramNetworkError) as exc:
                if stop_requested:
                    break
                if (loop.time() - attempt_started) > 60.0:
                    polling_backoff = 5.0
                wait_sec = polling_backoff
                if deadline_mono is not None:
                    rem = deadline_mono - loop.time()
                    if rem <= 2.0:
                        break
                    wait_sec = min(wait_sec, rem - 1.0)
                logger.warning("Transient Telegram error during polling (%s); retrying in %.0fs", exc, wait_sec)
                await asyncio.sleep(max(1.0, wait_sec))
                polling_backoff = min(polling_backoff * 2.0, 60.0)
    finally:
        stop_requested = True
        if stop_timer_task and not stop_timer_task.done():
            stop_timer_task.cancel()
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass
        _write_github_step_summary(monitor)
        await git_sync.push_state()
        await bot.session.close()
        await db.close()


def main() -> None:
    configure_logging()
    parser = argparse.ArgumentParser(description="Medicover Appointment & Chat Monitor Bot")
    parser.add_argument("--once", action="store_true", help="Run a single check cycle and exit")
    parser.add_argument(
        "--daemon-minutes",
        type=int,
        default=None,
        help="Run Telegram polling + monitor loop for N minutes (e.g. 177 for 3h window)",
    )
    parser.add_argument(
        "--sync-git-db",
        action="store_true",
        help="Encrypt and push data/state.enc to origin/db-state",
    )
    args = parser.parse_args()

    if args.once:
        asyncio.run(run_once(sync_git_db=args.sync_git_db))
    else:
        asyncio.run(
            run_daemon(
                duration_minutes=args.daemon_minutes,
                sync_git_db=args.sync_git_db,
            )
        )


if __name__ == "__main__":
    main()
