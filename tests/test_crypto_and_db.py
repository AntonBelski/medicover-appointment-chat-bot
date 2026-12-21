from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken

from medicover_bot.config import redact_secrets, register_secret_for_redaction
from medicover_bot.crypto import StateCipher
from medicover_bot.db import Database
from medicover_bot.models import parse_default_users_json


def test_cipher_roundtrip_and_wrong_key(tmp_path: Path) -> None:
    key1 = Fernet.generate_key().decode()
    key2 = "some-different-passphrase"

    c1 = StateCipher(key1)
    c2 = StateCipher(key2)

    ct = c1.encrypt_str("super-secret-password!")
    assert "super-secret" not in ct
    assert c1.decrypt_str(ct) == "super-secret-password!"

    with pytest.raises(InvalidToken):
        c2.decrypt_str(ct)

    with pytest.raises(ValueError):
        StateCipher("")

    # Test SQLite file snapshot encryption & decryption
    db_file = tmp_path / "src.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE t (x TEXT)")
    conn.execute("INSERT INTO t VALUES ('hello')")
    conn.commit()
    conn.close()

    enc_file = tmp_path / "state.enc"
    c1.encrypt_file(db_file, enc_file)
    assert b"SQLite format 3" not in enc_file.read_bytes()
    assert b"hello" not in enc_file.read_bytes()

    restored = tmp_path / "restored.db"
    c1.decrypt_file(enc_file, restored)
    conn2 = sqlite3.connect(str(restored))
    rows = conn2.execute("SELECT x FROM t").fetchall()
    conn2.close()
    assert rows == [("hello",)]

    with pytest.raises(InvalidToken):
        c2.decrypt_file(enc_file, tmp_path / "bad.db")


@pytest.mark.asyncio
async def test_database_multiuser_and_watches(tmp_path: Path) -> None:
    cipher = StateCipher(Fernet.generate_key().decode())
    db = Database(tmp_path / "test.db", cipher)
    await db.init()
    try:
        u1 = await db.upsert_user(
            username="1000001",
            password="!SecretPassword1",
            label="TestUser1",
            chat_internist_enabled=True,
            chat_poll_interval_seconds=45,
        )
        u2 = await db.upsert_user(
            username="9990001",
            password="OtherPassword2",
            label="Anton",
            chat_internist_enabled=False,
            chat_poll_interval_seconds=120,
        )
        assert u1.id != u2.id
        assert u1.chat_internist_enabled is True
        assert u1.chat_poll_interval_seconds == 45
        assert u2.chat_internist_enabled is False
        assert u2.chat_poll_interval_seconds == 120

        # Raw DB file must not contain plaintext passwords
        raw_db_bytes = (tmp_path / "test.db").read_bytes()
        assert b"!SecretPassword1" not in raw_db_bytes
        assert b"OtherPassword2" not in raw_db_bytes

        # Log redaction should mask passwords automatically
        assert "!SecretPassword1" not in redact_secrets("login password=!SecretPassword1 failed")
        register_secret_for_redaction("tok_abc_123456")
        assert "tok_abc_123456" not in redact_secrets("using tok_abc_123456 here")

        # Update per-user settings independently
        u2_upd = await db.update_user_chat_settings(
            u2.id,
            chat_internist_enabled=True,
            notify_on_close=True,
            repeat_while_open=True,
            chat_channel_keyword="pediatrician",
        )
        assert u2_upd is not None
        assert u2_upd.chat_internist_enabled is True
        assert u2_upd.notify_on_close is True
        assert u2_upd.repeat_while_open is True
        assert u2_upd.chat_channel_keyword == "pediatrician"

        # u1 stays untouched
        u1_check = await db.get_user(u1.id)
        assert u1_check is not None
        assert u1_check.chat_channel_keyword == "internist"
        assert u1_check.notify_on_close is False

        # Watches and slot deduplication
        w = await db.create_watch(
            user_id=u1.id,
            name="Internist Warsaw",
            region_id=204,
            region_name="Warszawa",
            specialty_id=10,
            specialty_name="Internista",
        )
        unseen = await db.filter_unnotified_slots(w.id, ["k1", "k2"])
        assert unseen == {"k1", "k2"}
        await db.mark_slots_notified(w.id, ["k1"])
        unseen2 = await db.filter_unnotified_slots(w.id, ["k1", "k2"])
        assert unseen2 == {"k2"}

        # Owner chat ID
        assert await db.get_owner_chat_id() is None
        await db.set_owner_chat_id(123456789)
        assert await db.get_owner_chat_id() == 123456789
        assert 123456789 in await db.get_allowed_chat_ids()
    finally:
        await db.close()


def test_parse_default_users_json() -> None:
    parsed = parse_default_users_json(
        '[{"username":"1000001","password":"pw1","label":"TestUser1","chat_internist_enabled":true}]'
    )
    assert len(parsed) == 1
    assert parsed[0]["username"] == "1000001"
    assert parsed[0]["password"] == "pw1"
    assert parsed[0]["label"] == "TestUser1"
    assert parsed[0]["chat_internist_enabled"] is True
    assert parsed[0]["chat_poll_interval_seconds"] == 300
    assert parsed[0]["always_notify_every_check"] is True
    assert parsed[0]["working_hours_only"] is True


@pytest.mark.asyncio
async def test_db_v1_to_v2_migration(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    cipher = StateCipher(Fernet.generate_key().decode())
    pw_enc = cipher.encrypt_str("LegacyPw!")

    # Create legacy v1 schema without always_notify_every_check / working_hours_only
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE users (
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
            chat_poll_interval_seconds INTEGER NOT NULL DEFAULT 60,
            chat_notify_cooldown_minutes INTEGER NOT NULL DEFAULT 10,
            notify_on_close INTEGER NOT NULL DEFAULT 0,
            repeat_while_open INTEGER NOT NULL DEFAULT 0,
            last_chat_checked_at TEXT,
            last_chat_available INTEGER,
            last_chat_ewt_minutes INTEGER,
            last_chat_title TEXT,
            last_chat_notified_at TEXT,
            last_channels_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        INSERT INTO users (
            username, password_enc, label, device_id, user_agent,
            auth_status, last_auth_error, chat_poll_interval_seconds, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "1000001",
            pw_enc,
            "LegacyUser",
            "dev-legacy",
            "UA",
            "mfa_required",
            "old error",
            60,
            "2026-12-19T00:00:00+00:00",
            "2026-12-19T00:00:00+00:00",
        ),
    )
    conn.commit()
    conn.close()

    db = Database(db_file, cipher)
    await db.init()
    try:
        u = await db.get_user_by_username("1000001")
        assert u is not None
        assert u.auth_status == "pending"
        assert u.last_auth_error is None
        assert u.chat_poll_interval_seconds == 300
        assert u.chat_poll_jitter_seconds == 180
        assert u.next_chat_check_at is None
        assert u.always_notify_every_check is True
        assert u.working_hours_only is True
        assert await db.get_meta("migration_v2_applied") == "1"
        assert await db.get_meta("migration_v3_applied") == "1"

        # Subsequent manual toggles must survive re-init
        await db.update_user_chat_settings(
            u.id,
            chat_poll_interval_seconds=60,
            chat_poll_jitter_seconds=60,
            always_notify_every_check=False,
        )
    finally:
        await db.close()

    db2 = Database(db_file, cipher)
    await db2.init()
    try:
        u2 = await db2.get_user_by_username("1000001")
        assert u2 is not None
        assert u2.chat_poll_interval_seconds == 60
        assert u2.chat_poll_jitter_seconds == 60
        assert u2.always_notify_every_check is False
    finally:
        await db2.close()
