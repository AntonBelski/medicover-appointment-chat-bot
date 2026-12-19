from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from medicover_bot.crypto import StateCipher
from medicover_bot.db import Database
from medicover_bot.git_sync import EncryptedGitStateSync


@pytest.mark.asyncio
async def test_encrypted_git_state_sync_isolated(tmp_path: Path) -> None:
    remote_dir = tmp_path / "remote.git"
    work_dir = tmp_path / "repo"
    verify_dir = tmp_path / "verify"

    subprocess.run(["git", "init", "--bare", str(remote_dir)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(work_dir)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=work_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=work_dir, check=True)
    subprocess.run(["git", "remote", "add", "origin", str(remote_dir)], cwd=work_dir, check=True)

    (work_dir / "README.md").write_text("hello\n")
    subprocess.run(["git", "add", "README.md"], cwd=work_dir, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=work_dir, check=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=work_dir, check=True, capture_output=True)

    key = Fernet.generate_key().decode()
    cipher = StateCipher(key)
    db_path = work_dir / "data" / "medicover_bot.db"
    enc_path = work_dir / "data" / "state.enc"

    db = Database(db_path, cipher)
    await db.init()
    await db.upsert_user("1000001", "SecretPass123", "TestUser1", chat_internist_enabled=True)
    await db.close()

    syncer = EncryptedGitStateSync(
        db_path=db_path,
        encrypted_path=enc_path,
        cipher=cipher,
        enabled=True,
        repo_dir=work_dir,
    )
    ok = await syncer.push_state()
    assert ok is True

    # Ensure main branch was untouched and has only README.md
    main_files = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", "origin/main"],
        cwd=work_dir,
        text=True,
    ).splitlines()
    assert main_files == ["README.md"]

    # Ensure db-state branch contains ONLY data/state.enc
    state_files = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", "origin/db-state"],
        cwd=work_dir,
        text=True,
    ).splitlines()
    assert state_files == ["data/state.enc"]

    # Clone/checkout db-state into a clean location and decrypt
    verify_dir.mkdir()
    subprocess.run(["git", "clone", "-b", "db-state", str(remote_dir), str(verify_dir)], check=True, capture_output=True)
    restored_db_path = verify_dir / "restored.db"
    restore_syncer = EncryptedGitStateSync(
        db_path=restored_db_path,
        encrypted_path=verify_dir / "data" / "state.enc",
        cipher=cipher,
        enabled=False,
        repo_dir=verify_dir,
    )
    assert restore_syncer.restore_state() is True

    db2 = Database(restored_db_path, cipher)
    await db2.init()
    u = await db2.get_user_by_username("1000001")
    await db2.close()
    assert u is not None
    assert u.password == "SecretPass123"
    assert u.label == "TestUser1"
