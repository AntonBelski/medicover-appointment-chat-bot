from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

SQLITE_HEADER = b"SQLite format 3\x00"


def normalize_fernet_key(raw_key: str) -> bytes:
    """Return a valid Fernet key, deriving one from an arbitrary passphrase if needed."""
    cleaned = (raw_key or "").strip()
    if not cleaned:
        raise ValueError("STATE_ENCRYPTION_KEY must not be empty")
    candidate = cleaned.encode("utf-8")
    try:
        Fernet(candidate)
        return candidate
    except Exception:
        digest = hashlib.sha256(candidate).digest()
        return base64.urlsafe_b64encode(digest)


class StateCipher:
    """Authenticated symmetric encryption helper for SQLite fields and state snapshots."""

    def __init__(self, key: str) -> None:
        self._fernet = Fernet(normalize_fernet_key(key))

    def encrypt_str(self, plaintext: str) -> str:
        if plaintext is None:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt_str(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._fernet.encrypt(data)

    def decrypt_bytes(self, token: bytes) -> bytes:
        return self._fernet.decrypt(token)

    def encrypt_file(self, src_path: Path, dst_path: Path) -> None:
        """
        Safely snapshot (via SQLite backup API when src is a SQLite database)
        and atomically write Fernet-encrypted bytes to dst_path.
        """
        if not src_path.exists():
            raise FileNotFoundError(f"Source state file does not exist: {src_path}")

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with src_path.open("rb") as f:
            header = f.read(16)

        if header == SQLITE_HEADER:
            with tempfile.TemporaryDirectory() as tmp_dir:
                snapshot_path = Path(tmp_dir) / "snapshot.db"
                src_conn = sqlite3.connect(str(src_path))
                dst_conn = sqlite3.connect(str(snapshot_path))
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close()
                    src_conn.close()
                raw_bytes = snapshot_path.read_bytes()
        else:
            raw_bytes = src_path.read_bytes()

        encrypted = self.encrypt_bytes(raw_bytes)
        tmp_dst = dst_path.with_name(f"{dst_path.name}.tmp")
        tmp_dst.write_bytes(encrypted)
        os.replace(tmp_dst, dst_path)

    def decrypt_file(self, src_path: Path, dst_path: Path) -> None:
        """Decrypt src_path and atomically replace dst_path."""
        if not src_path.exists():
            raise FileNotFoundError(f"Encrypted state file does not exist: {src_path}")
        encrypted = src_path.read_bytes()
        try:
            plaintext = self.decrypt_bytes(encrypted)
        except InvalidToken:
            raise
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_dst = dst_path.with_name(f"{dst_path.name}.tmp")
        tmp_dst.write_bytes(plaintext)
        os.replace(tmp_dst, dst_path)
