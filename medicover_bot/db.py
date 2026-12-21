from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import aiosqlite

from medicover_bot.config import register_secret_for_redaction
from medicover_bot.crypto import StateCipher
from medicover_bot.models import AppointmentWatch, MedicoverUser

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Async SQLite store with column-level encryption for user credentials and tokens."""

    def __init__(self, db_path: Path, cipher: StateCipher) -> None:
        self.db_path = db_path
        self.cipher = cipher
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path), timeout=30.0)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA foreign_keys = ON")
        await self._conn.execute("PRAGMA journal_mode = DELETE")
        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS app_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_enc TEXT NOT NULL,
                label TEXT NOT NULL,
                device_id TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                refresh_token_enc TEXT,
                access_token_enc TEXT,
                token_expires_at REAL,
                auth_status TEXT NOT NULL DEFAULT 'pending',
                last_auth_error TEXT,
                mfa_cooldown_until REAL,
                chat_internist_enabled INTEGER NOT NULL DEFAULT 1,
                chat_channel_keyword TEXT NOT NULL DEFAULT 'internist',
                chat_poll_interval_seconds INTEGER NOT NULL DEFAULT 300,
                chat_poll_jitter_seconds INTEGER NOT NULL DEFAULT 180,
                chat_notify_cooldown_minutes INTEGER NOT NULL DEFAULT 10,
                notify_on_close INTEGER NOT NULL DEFAULT 0,
                repeat_while_open INTEGER NOT NULL DEFAULT 0,
                always_notify_every_check INTEGER NOT NULL DEFAULT 1,
                working_hours_only INTEGER NOT NULL DEFAULT 1,
                last_chat_checked_at TEXT,
                next_chat_check_at TEXT,
                last_chat_available INTEGER,
                last_chat_ewt_minutes INTEGER,
                last_chat_title TEXT,
                last_chat_notified_at TEXT,
                last_channels_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS appointment_watches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                enabled INTEGER NOT NULL DEFAULT 1,
                name TEXT NOT NULL,
                region_id INTEGER NOT NULL,
                region_name TEXT NOT NULL,
                specialty_id INTEGER NOT NULL,
                specialty_name TEXT NOT NULL,
                clinic_id INTEGER,
                clinic_name TEXT,
                doctor_id INTEGER,
                doctor_name TEXT,
                date_from TEXT,
                date_to TEXT,
                time_from TEXT,
                time_to TEXT,
                slot_search_type INTEGER NOT NULL DEFAULT 0,
                poll_interval_seconds INTEGER NOT NULL DEFAULT 180,
                last_checked_at TEXT,
                last_found_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notified_slots (
                watch_id INTEGER NOT NULL REFERENCES appointment_watches(id) ON DELETE CASCADE,
                slot_key TEXT NOT NULL,
                notified_at TEXT NOT NULL,
                PRIMARY KEY (watch_id, slot_key)
            );

            CREATE TABLE IF NOT EXISTS check_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                check_type TEXT NOT NULL,
                ok INTEGER NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        await self._conn.commit()
        await self._apply_migrations()
        # Register existing secrets for log redaction on startup
        for user in await self.list_users():
            register_secret_for_redaction(user.password)
            register_secret_for_redaction(user.refresh_token)
            register_secret_for_redaction(user.access_token)

    async def _apply_migrations(self) -> None:
        cur = await self.conn.execute("PRAGMA table_info(users)")
        existing_cols = {str(row["name"]) for row in await cur.fetchall()}
        if "always_notify_every_check" not in existing_cols:
            await self.conn.execute(
                "ALTER TABLE users ADD COLUMN always_notify_every_check INTEGER NOT NULL DEFAULT 1"
            )
        if "working_hours_only" not in existing_cols:
            await self.conn.execute(
                "ALTER TABLE users ADD COLUMN working_hours_only INTEGER NOT NULL DEFAULT 1"
            )
        if "chat_poll_jitter_seconds" not in existing_cols:
            await self.conn.execute(
                "ALTER TABLE users ADD COLUMN chat_poll_jitter_seconds INTEGER NOT NULL DEFAULT 180"
            )
        if "next_chat_check_at" not in existing_cols:
            await self.conn.execute(
                "ALTER TABLE users ADD COLUMN next_chat_check_at TEXT"
            )
        await self.conn.commit()

        if await self.get_meta("migration_v2_applied") != "1":
            await self.conn.execute(
                """
                UPDATE users
                SET auth_status = 'pending', last_auth_error = NULL
                WHERE auth_status = 'mfa_required' AND refresh_token_enc IS NULL
                """
            )
            await self.conn.execute(
                "UPDATE users SET chat_poll_interval_seconds = 300 WHERE chat_poll_interval_seconds = 60"
            )
            await self.conn.execute(
                "UPDATE users SET always_notify_every_check = 1, working_hours_only = 1"
            )
            await self.conn.execute(
                """
                INSERT INTO app_meta (key, value) VALUES ('migration_v2_applied', '1')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """
            )
            await self.conn.commit()

        if await self.get_meta("migration_v3_applied") != "1":
            await self.conn.execute("UPDATE users SET chat_poll_jitter_seconds = 180")
            await self.conn.execute(
                """
                INSERT INTO app_meta (key, value) VALUES ('migration_v3_applied', '1')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """
            )
            await self.conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database is not initialized; call await db.init() first")
        return self._conn

    # --- App metadata ---

    async def get_meta(self, key: str) -> str | None:
        cur = await self.conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,))
        row = await cur.fetchone()
        return str(row["value"]) if row else None

    async def set_meta(self, key: str, value: str) -> None:
        await self.conn.execute(
            """
            INSERT INTO app_meta (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        await self.conn.commit()

    async def get_owner_chat_id(self) -> int | None:
        raw = await self.get_meta("owner_chat_id")
        if not raw:
            return None
        try:
            return int(raw)
        except ValueError:
            return None

    async def set_owner_chat_id(self, chat_id: int) -> None:
        await self.set_meta("owner_chat_id", str(chat_id))
        await self.add_allowed_chat_id(chat_id)

    async def get_allowed_chat_ids(self) -> set[int]:
        raw = await self.get_meta("allowed_chat_ids")
        result: set[int] = set()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    for item in parsed:
                        result.add(int(item))
            except (ValueError, TypeError):
                pass
        owner = await self.get_owner_chat_id()
        if owner is not None:
            result.add(owner)
        return result

    async def add_allowed_chat_id(self, chat_id: int) -> None:
        current = await self.get_allowed_chat_ids()
        current.add(int(chat_id))
        await self.set_meta("allowed_chat_ids", json.dumps(sorted(current)))

    # --- Users ---

    def _row_to_user(self, row: aiosqlite.Row) -> MedicoverUser:
        password = self.cipher.decrypt_str(row["password_enc"])
        refresh_token = self.cipher.decrypt_str(row["refresh_token_enc"]) if row["refresh_token_enc"] else None
        access_token = self.cipher.decrypt_str(row["access_token_enc"]) if row["access_token_enc"] else None

        register_secret_for_redaction(password)
        register_secret_for_redaction(refresh_token)
        register_secret_for_redaction(access_token)

        raw_avail = row["last_chat_available"]
        last_avail: bool | None = None if raw_avail is None else bool(raw_avail)

        return MedicoverUser(
            id=int(row["id"]),
            username=str(row["username"]),
            password=password,
            label=str(row["label"]),
            device_id=str(row["device_id"]),
            user_agent=str(row["user_agent"]),
            refresh_token=refresh_token or None,
            access_token=access_token or None,
            token_expires_at=float(row["token_expires_at"]) if row["token_expires_at"] is not None else None,
            auth_status=str(row["auth_status"]),
            last_auth_error=row["last_auth_error"],
            mfa_cooldown_until=float(row["mfa_cooldown_until"]) if row["mfa_cooldown_until"] is not None else None,
            chat_internist_enabled=bool(row["chat_internist_enabled"]),
            chat_channel_keyword=str(row["chat_channel_keyword"]),
            chat_poll_interval_seconds=int(row["chat_poll_interval_seconds"]),
            chat_poll_jitter_seconds=int(row["chat_poll_jitter_seconds"]),
            chat_notify_cooldown_minutes=int(row["chat_notify_cooldown_minutes"]),
            notify_on_close=bool(row["notify_on_close"]),
            repeat_while_open=bool(row["repeat_while_open"]),
            always_notify_every_check=bool(row["always_notify_every_check"]),
            working_hours_only=bool(row["working_hours_only"]),
            last_chat_checked_at=row["last_chat_checked_at"],
            next_chat_check_at=row["next_chat_check_at"],
            last_chat_available=last_avail,
            last_chat_ewt_minutes=int(row["last_chat_ewt_minutes"]) if row["last_chat_ewt_minutes"] is not None else None,
            last_chat_title=row["last_chat_title"],
            last_chat_notified_at=row["last_chat_notified_at"],
            last_channels_json=row["last_channels_json"],
        )

    async def list_users(self) -> list[MedicoverUser]:
        cur = await self.conn.execute("SELECT * FROM users ORDER BY id ASC")
        rows = await cur.fetchall()
        return [self._row_to_user(r) for r in rows]

    async def get_user(self, user_id: int) -> MedicoverUser | None:
        cur = await self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = await cur.fetchone()
        return self._row_to_user(row) if row else None

    async def get_user_by_username(self, username: str) -> MedicoverUser | None:
        cur = await self.conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),))
        row = await cur.fetchone()
        return self._row_to_user(row) if row else None

    async def upsert_user(
        self,
        username: str,
        password: str,
        label: str | None = None,
        *,
        user_agent: str | None = None,
        chat_internist_enabled: bool = True,
        chat_channel_keyword: str = "internist",
        chat_poll_interval_seconds: int = 300,
        chat_poll_jitter_seconds: int = 180,
        chat_notify_cooldown_minutes: int = 10,
        notify_on_close: bool = False,
        repeat_while_open: bool = False,
        always_notify_every_check: bool = True,
        working_hours_only: bool = True,
    ) -> MedicoverUser:
        clean_username = username.strip()
        clean_label = (label or clean_username).strip() or clean_username
        register_secret_for_redaction(password)
        password_enc = self.cipher.encrypt_str(password)
        now = _utc_now_iso()

        existing = await self.get_user_by_username(clean_username)
        if existing is None:
            device_id = str(uuid.uuid4())
            ua = user_agent or DEFAULT_USER_AGENT
            cur = await self.conn.execute(
                """
                INSERT INTO users (
                    username, password_enc, label, device_id, user_agent,
                    chat_internist_enabled, chat_channel_keyword,
                    chat_poll_interval_seconds, chat_poll_jitter_seconds,
                    chat_notify_cooldown_minutes,
                    notify_on_close, repeat_while_open,
                    always_notify_every_check, working_hours_only,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_username,
                    password_enc,
                    clean_label,
                    device_id,
                    ua,
                    int(chat_internist_enabled),
                    chat_channel_keyword.strip() or "internist",
                    max(15, int(chat_poll_interval_seconds)),
                    max(0, int(chat_poll_jitter_seconds)),
                    max(1, int(chat_notify_cooldown_minutes)),
                    int(notify_on_close),
                    int(repeat_while_open),
                    int(always_notify_every_check),
                    int(working_hours_only),
                    now,
                    now,
                ),
            )
            await self.conn.commit()
            user = await self.get_user(int(cur.lastrowid))
            assert user is not None
            return user

        password_changed = existing.password != password
        if password_changed:
            await self.conn.execute(
                """
                UPDATE users
                SET password_enc = ?, label = ?,
                    refresh_token_enc = NULL, access_token_enc = NULL, token_expires_at = NULL,
                    auth_status = 'pending', last_auth_error = NULL, updated_at = ?
                WHERE id = ?
                """,
                (password_enc, clean_label, now, existing.id),
            )
        else:
            await self.conn.execute(
                "UPDATE users SET label = ?, updated_at = ? WHERE id = ?",
                (clean_label, now, existing.id),
            )
        await self.conn.commit()
        user = await self.get_user(existing.id)
        assert user is not None
        return user

    async def delete_user(self, user_id: int) -> bool:
        cur = await self.conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def update_user_tokens(
        self,
        user_id: int,
        *,
        device_id: str | None = None,
        user_agent: str | None = None,
        refresh_token: str | None,
        access_token: str | None,
        token_expires_at: float | None,
        auth_status: str,
        last_auth_error: str | None = None,
        mfa_cooldown_until: float | None = None,
    ) -> MedicoverUser | None:
        register_secret_for_redaction(refresh_token)
        register_secret_for_redaction(access_token)
        refresh_enc = self.cipher.encrypt_str(refresh_token) if refresh_token else None
        access_enc = self.cipher.encrypt_str(access_token) if access_token else None
        now = _utc_now_iso()

        current = await self.get_user(user_id)
        if current is None:
            return None

        await self.conn.execute(
            """
            UPDATE users
            SET device_id = ?,
                user_agent = ?,
                refresh_token_enc = ?,
                access_token_enc = ?,
                token_expires_at = ?,
                auth_status = ?,
                last_auth_error = ?,
                mfa_cooldown_until = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                device_id or current.device_id,
                user_agent or current.user_agent,
                refresh_enc,
                access_enc,
                token_expires_at,
                auth_status,
                last_auth_error,
                mfa_cooldown_until,
                now,
                user_id,
            ),
        )
        await self.conn.commit()
        return await self.get_user(user_id)

    async def update_user_chat_settings(
        self,
        user_id: int,
        *,
        label: str | None = None,
        chat_internist_enabled: bool | None = None,
        chat_channel_keyword: str | None = None,
        chat_poll_interval_seconds: int | None = None,
        chat_poll_jitter_seconds: int | None = None,
        chat_notify_cooldown_minutes: int | None = None,
        notify_on_close: bool | None = None,
        repeat_while_open: bool | None = None,
        always_notify_every_check: bool | None = None,
        working_hours_only: bool | None = None,
    ) -> MedicoverUser | None:
        updates: list[str] = []
        params: list[Any] = []
        if label is not None:
            updates.append("label = ?")
            params.append(label.strip() or str(user_id))
        if chat_internist_enabled is not None:
            updates.append("chat_internist_enabled = ?")
            params.append(int(chat_internist_enabled))
        if chat_channel_keyword is not None:
            updates.append("chat_channel_keyword = ?")
            params.append(chat_channel_keyword.strip() or "internist")
        if chat_poll_interval_seconds is not None:
            updates.append("chat_poll_interval_seconds = ?")
            params.append(max(15, int(chat_poll_interval_seconds)))
        if chat_poll_jitter_seconds is not None:
            updates.append("chat_poll_jitter_seconds = ?")
            params.append(max(0, int(chat_poll_jitter_seconds)))
        if chat_notify_cooldown_minutes is not None:
            updates.append("chat_notify_cooldown_minutes = ?")
            params.append(max(1, int(chat_notify_cooldown_minutes)))
        if notify_on_close is not None:
            updates.append("notify_on_close = ?")
            params.append(int(notify_on_close))
        if repeat_while_open is not None:
            updates.append("repeat_while_open = ?")
            params.append(int(repeat_while_open))
        if always_notify_every_check is not None:
            updates.append("always_notify_every_check = ?")
            params.append(int(always_notify_every_check))
        if working_hours_only is not None:
            updates.append("working_hours_only = ?")
            params.append(int(working_hours_only))

        if not updates:
            return await self.get_user(user_id)

        updates.append("updated_at = ?")
        params.append(_utc_now_iso())
        params.append(user_id)
        await self.conn.execute(
            f"UPDATE users SET {', '.join(updates)} WHERE id = ?",
            params,
        )
        await self.conn.commit()
        return await self.get_user(user_id)

    async def update_user_chat_state(
        self,
        user_id: int,
        *,
        checked_at: str,
        available: bool,
        ewt_minutes: int | None,
        title: str | None,
        channels_json: str,
        notified_at: str | None = None,
        next_check_at: str | None = None,
    ) -> MedicoverUser | None:
        if notified_at is not None:
            await self.conn.execute(
                """
                UPDATE users
                SET last_chat_checked_at = ?,
                    next_chat_check_at = ?,
                    last_chat_available = ?,
                    last_chat_ewt_minutes = ?,
                    last_chat_title = ?,
                    last_channels_json = ?,
                    last_chat_notified_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    checked_at,
                    next_check_at,
                    int(available),
                    ewt_minutes,
                    title,
                    channels_json,
                    notified_at,
                    _utc_now_iso(),
                    user_id,
                ),
            )
        else:
            await self.conn.execute(
                """
                UPDATE users
                SET last_chat_checked_at = ?,
                    next_chat_check_at = ?,
                    last_chat_available = ?,
                    last_chat_ewt_minutes = ?,
                    last_chat_title = ?,
                    last_channels_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    checked_at,
                    next_check_at,
                    int(available),
                    ewt_minutes,
                    title,
                    channels_json,
                    _utc_now_iso(),
                    user_id,
                ),
            )
        await self.conn.commit()
        return await self.get_user(user_id)

    async def update_user_chat_checked_at(
        self,
        user_id: int,
        checked_at: str,
        *,
        next_check_at: str | None = None,
    ) -> None:
        await self.conn.execute(
            """
            UPDATE users
            SET last_chat_checked_at = ?, next_chat_check_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (checked_at, next_check_at, _utc_now_iso(), user_id),
        )
        await self.conn.commit()

    # --- Appointment watches ---

    def _row_to_watch(self, row: aiosqlite.Row) -> AppointmentWatch:
        return AppointmentWatch(
            id=int(row["id"]),
            user_id=int(row["user_id"]),
            enabled=bool(row["enabled"]),
            name=str(row["name"]),
            region_id=int(row["region_id"]),
            region_name=str(row["region_name"]),
            specialty_id=int(row["specialty_id"]),
            specialty_name=str(row["specialty_name"]),
            clinic_id=int(row["clinic_id"]) if row["clinic_id"] is not None else None,
            clinic_name=row["clinic_name"],
            doctor_id=int(row["doctor_id"]) if row["doctor_id"] is not None else None,
            doctor_name=row["doctor_name"],
            date_from=row["date_from"],
            date_to=row["date_to"],
            time_from=row["time_from"],
            time_to=row["time_to"],
            slot_search_type=int(row["slot_search_type"]),
            poll_interval_seconds=int(row["poll_interval_seconds"]),
            last_checked_at=row["last_checked_at"],
            last_found_count=int(row["last_found_count"]),
            last_error=row["last_error"],
        )

    async def list_watches(self, user_id: int | None = None) -> list[AppointmentWatch]:
        if user_id is None:
            cur = await self.conn.execute("SELECT * FROM appointment_watches ORDER BY id ASC")
        else:
            cur = await self.conn.execute(
                "SELECT * FROM appointment_watches WHERE user_id = ? ORDER BY id ASC",
                (user_id,),
            )
        rows = await cur.fetchall()
        return [self._row_to_watch(r) for r in rows]

    async def get_watch(self, watch_id: int) -> AppointmentWatch | None:
        cur = await self.conn.execute("SELECT * FROM appointment_watches WHERE id = ?", (watch_id,))
        row = await cur.fetchone()
        return self._row_to_watch(row) if row else None

    async def create_watch(
        self,
        *,
        user_id: int,
        name: str,
        region_id: int,
        region_name: str,
        specialty_id: int,
        specialty_name: str,
        clinic_id: int | None = None,
        clinic_name: str | None = None,
        doctor_id: int | None = None,
        doctor_name: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        slot_search_type: int = 0,
        poll_interval_seconds: int = 180,
        enabled: bool = True,
    ) -> AppointmentWatch:
        now = _utc_now_iso()
        cur = await self.conn.execute(
            """
            INSERT INTO appointment_watches (
                user_id, enabled, name, region_id, region_name,
                specialty_id, specialty_name, clinic_id, clinic_name,
                doctor_id, doctor_name, date_from, date_to,
                time_from, time_to, slot_search_type, poll_interval_seconds,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                int(enabled),
                name.strip(),
                region_id,
                region_name.strip(),
                specialty_id,
                specialty_name.strip(),
                clinic_id,
                clinic_name,
                doctor_id,
                doctor_name,
                date_from,
                date_to,
                time_from,
                time_to,
                slot_search_type,
                max(30, int(poll_interval_seconds)),
                now,
                now,
            ),
        )
        await self.conn.commit()
        watch = await self.get_watch(int(cur.lastrowid))
        assert watch is not None
        return watch

    async def toggle_watch(self, watch_id: int, enabled: bool) -> AppointmentWatch | None:
        await self.conn.execute(
            "UPDATE appointment_watches SET enabled = ?, updated_at = ? WHERE id = ?",
            (int(enabled), _utc_now_iso(), watch_id),
        )
        await self.conn.commit()
        return await self.get_watch(watch_id)

    async def update_watch_interval(self, watch_id: int, poll_interval_seconds: int) -> AppointmentWatch | None:
        await self.conn.execute(
            "UPDATE appointment_watches SET poll_interval_seconds = ?, updated_at = ? WHERE id = ?",
            (max(30, int(poll_interval_seconds)), _utc_now_iso(), watch_id),
        )
        await self.conn.commit()
        return await self.get_watch(watch_id)

    async def delete_watch(self, watch_id: int) -> bool:
        cur = await self.conn.execute("DELETE FROM appointment_watches WHERE id = ?", (watch_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def update_watch_state(
        self,
        watch_id: int,
        *,
        checked_at: str,
        found_count: int,
        last_error: str | None = None,
    ) -> AppointmentWatch | None:
        await self.conn.execute(
            """
            UPDATE appointment_watches
            SET last_checked_at = ?, last_found_count = ?, last_error = ?, updated_at = ?
            WHERE id = ?
            """,
            (checked_at, found_count, last_error, _utc_now_iso(), watch_id),
        )
        await self.conn.commit()
        return await self.get_watch(watch_id)

    # --- Slot deduplication & history ---

    async def filter_unnotified_slots(self, watch_id: int, slot_keys: list[str]) -> set[str]:
        if not slot_keys:
            return set()
        placeholders = ",".join("?" for _ in slot_keys)
        cur = await self.conn.execute(
            f"SELECT slot_key FROM notified_slots WHERE watch_id = ? AND slot_key IN ({placeholders})",
            [watch_id, *slot_keys],
        )
        seen = {str(r["slot_key"]) for r in await cur.fetchall()}
        return {k for k in slot_keys if k not in seen}

    async def mark_slots_notified(self, watch_id: int, slot_keys: list[str]) -> None:
        if not slot_keys:
            return
        now = _utc_now_iso()
        await self.conn.executemany(
            """
            INSERT INTO notified_slots (watch_id, slot_key, notified_at)
            VALUES (?, ?, ?)
            ON CONFLICT(watch_id, slot_key) DO UPDATE SET notified_at = excluded.notified_at
            """,
            [(watch_id, k, now) for k in slot_keys],
        )
        await self.conn.commit()

    async def add_check_history(self, user_id: int | None, check_type: str, ok: bool, summary: str) -> None:
        await self.conn.execute(
            """
            INSERT INTO check_history (user_id, check_type, ok, summary, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, check_type, int(ok), summary[:500], _utc_now_iso()),
        )
        await self.conn.commit()

    async def prune_old_records(self, slot_retention_days: int = 7, max_history_rows: int = 200) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=slot_retention_days)).isoformat()
        await self.conn.execute("DELETE FROM notified_slots WHERE notified_at < ?", (cutoff,))
        await self.conn.execute(
            """
            DELETE FROM check_history
            WHERE id NOT IN (
                SELECT id FROM check_history ORDER BY id DESC LIMIT ?
            )
            """,
            (max_history_rows,),
        )
        await self.conn.commit()
