from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import tempfile
from pathlib import Path

from medicover_bot.config import Settings, configure_logging
from medicover_bot.crypto import StateCipher

logger = logging.getLogger(__name__)


class EncryptedGitStateSync:
    """
    Encrypts SQLite state into `data/state.enc` and atomically pushes ONLY
    that ciphertext file to the orphan `db-state` branch using an isolated
    GIT_INDEX_FILE, keeping `main` and the working tree untouched.
    """

    def __init__(
        self,
        db_path: Path,
        encrypted_path: Path,
        cipher: StateCipher,
        enabled: bool = True,
        repo_dir: Path | None = None,
    ) -> None:
        self.db_path = db_path
        self.encrypted_path = encrypted_path
        self.cipher = cipher
        self.enabled = enabled
        self.repo_dir = repo_dir or Path.cwd()
        self._lock = asyncio.Lock()

    def restore_state(self) -> bool:
        """Decrypt `encrypted_path` into `db_path` if `encrypted_path` exists."""
        if not self.encrypted_path.exists():
            logger.info("No encrypted state file at %s; starting fresh DB.", self.encrypted_path)
            return False
        self.cipher.decrypt_file(self.encrypted_path, self.db_path)
        logger.info("Restored encrypted database from %s.", self.encrypted_path)
        return True

    def push_state_sync(self) -> bool:
        """Synchronous helper to encrypt DB and optionally push `state.enc` to `origin/db-state`."""
        if not self.db_path.exists():
            logger.debug("Skipping state sync; DB file %s does not exist yet.", self.db_path)
            return False

        self.cipher.encrypt_file(self.db_path, self.encrypted_path)
        if not self.enabled:
            return True

        try:
            rel_enc_path = self.encrypted_path.resolve().relative_to(self.repo_dir.resolve())
        except ValueError:
            rel_enc_path = self.encrypted_path

        def _git(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                cmd,
                cwd=str(self.repo_dir),
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )

        with tempfile.TemporaryDirectory() as tmp_dir:
            idx_path = str(Path(tmp_dir) / "git_index")
            env = os.environ.copy()
            env["GIT_INDEX_FILE"] = idx_path
            env.setdefault("GIT_AUTHOR_NAME", "github-actions[bot]")
            env.setdefault("GIT_AUTHOR_EMAIL", "github-actions[bot]@users.noreply.github.com")
            env.setdefault("GIT_COMMITTER_NAME", "github-actions[bot]")
            env.setdefault("GIT_COMMITTER_EMAIL", "github-actions[bot]@users.noreply.github.com")

            try:
                _git(["git", "add", "-f", rel_enc_path.as_posix()], env)
                tree_sha = _git(["git", "write-tree"], env).stdout.strip()
                commit_sha = _git(
                    ["git", "commit-tree", tree_sha, "-m", "Update encrypted bot state"],
                    env,
                ).stdout.strip()
                _git(
                    ["git", "push", "-f", "origin", f"{commit_sha}:refs/heads/db-state"],
                    env,
                )
                logger.info("Encrypted state pushed to origin/db-state (%s).", rel_enc_path.as_posix())
                return True
            except subprocess.CalledProcessError as exc:
                err_msg = (exc.stderr or exc.stdout or str(exc)).strip()
                logger.warning("Encrypted git db-state sync failed: %s", err_msg)
                return False

    async def push_state(self) -> bool:
        """Async serialized wrapper for encrypting and pushing state."""
        async with self._lock:
            return await asyncio.to_thread(self.push_state_sync)


def _cli() -> int:
    configure_logging()
    settings = Settings.from_env()
    if not settings.state_encryption_key:
        logger.warning("STATE_ENCRYPTION_KEY is not set; skipping encrypted git sync.")
        return 0
    if not settings.database_path.exists():
        logger.info("Database file %s does not exist; nothing to sync.", settings.database_path)
        return 0
    cipher = StateCipher(settings.state_encryption_key)
    syncer = EncryptedGitStateSync(
        db_path=settings.database_path,
        encrypted_path=settings.encrypted_state_path,
        cipher=cipher,
        enabled=True,
    )
    ok = syncer.push_state_sync()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_cli())
