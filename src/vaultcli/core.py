from __future__ import annotations

import secrets
import sqlite3
import string
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class VaultError(Exception):
    """A safe-to-display vault error."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise VaultError("Master password cannot be empty")
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024).derive(
        password.encode("utf-8")
    )


def _encrypt(key: bytes, plaintext: str, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)


def _decrypt(key: bytes, payload: bytes, aad: bytes) -> str:
    try:
        return AESGCM(key).decrypt(payload[:12], payload[12:], aad).decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError) as exc:
        raise VaultError("Vault data is corrupted or authentication failed") from exc


class Vault:
    def __init__(self, path: str | Path, key: bytes, connection: sqlite3.Connection):
        self.path = Path(path)
        self._key = key
        self._db = connection
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")

    @classmethod
    def create(cls, path: str | Path, admin: str, password: str, history_limit: int = 10) -> Vault:
        path = Path(path)
        if path.exists():
            raise VaultError(f"Vault already exists: {path}")
        if not admin.strip():
            raise VaultError("Admin username cannot be empty")
        if history_limit < 0:
            raise VaultError("History limit cannot be negative")

        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA journal_mode = DELETE")
            db.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                CREATE TABLE credentials (
                    id INTEGER PRIMARY KEY,
                    service TEXT NOT NULL COLLATE NOCASE,
                    username TEXT NOT NULL,
                    password BLOB,
                    website TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(service, username)
                );
                CREATE TABLE password_history (
                    id INTEGER PRIMARY KEY,
                    credential_id INTEGER NOT NULL REFERENCES credentials(id) ON DELETE CASCADE,
                    password BLOB NOT NULL,
                    replaced_at TEXT NOT NULL
                );
                """
            )
            salt = secrets.token_bytes(16)
            vault_key = secrets.token_bytes(32)
            wrapping_key = _derive_key(password, salt)
            wrapped_key = _encrypt(wrapping_key, vault_key.hex(), b"vault-key-v1")
            metadata = {
                "format_version": b"1",
                "admin": admin.strip().encode(),
                "salt": salt,
                "wrapped_key": wrapped_key,
                "history_limit": str(history_limit).encode(),
            }
            db.executemany("INSERT INTO metadata(key, value) VALUES (?, ?)", metadata.items())
            db.commit()
            return cls(path, vault_key, db)
        except Exception:
            db.close()
            path.unlink(missing_ok=True)
            raise

    @classmethod
    def open(cls, path: str | Path, password: str) -> Vault:
        path = Path(path)
        if not path.is_file():
            raise VaultError(f"Vault not found: {path}")
        try:
            db = sqlite3.connect(path)
            db.execute("PRAGMA journal_mode = DELETE")
            rows = dict(db.execute("SELECT key, value FROM metadata"))
            if rows.get("format_version") != b"1":
                raise VaultError("Unsupported vault format version")
            wrapping_key = _derive_key(password, rows["salt"])
            key = bytes.fromhex(_decrypt(wrapping_key, rows["wrapped_key"], b"vault-key-v1"))
            return cls(path, key, db)
        except (sqlite3.Error, KeyError, ValueError, VaultError) as exc:
            try:
                db.close()
            except UnboundLocalError:
                pass
            if isinstance(exc, VaultError) and str(exc) in {
                "Master password cannot be empty",
                "Unsupported vault format version",
            }:
                raise
            raise VaultError("Incorrect master password or invalid vault") from exc

    def close(self) -> None:
        self._key = b""
        self._db.close()

    def __enter__(self) -> Vault:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _transaction(self):
        try:
            yield
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

    @property
    def history_limit(self) -> int:
        row = self._db.execute("SELECT value FROM metadata WHERE key = 'history_limit'").fetchone()
        return int(row[0])

    def add(self, service: str, username: str, password: str, website: str = "") -> int:
        if not service.strip() or not username.strip() or not password:
            raise VaultError("Service, username, and password are required")
        now = _now()
        try:
            with self._transaction():
                cursor = self._db.execute(
                    "INSERT INTO credentials(service, username, website, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (service.strip(), username.strip(), website.strip(), now, now),
                )
                credential_id = cursor.lastrowid
                encrypted = _encrypt(self._key, password, f"credential:{credential_id}".encode())
                self._db.execute("UPDATE credentials SET password = ? WHERE id = ?", (encrypted, credential_id))
            return credential_id
        except sqlite3.IntegrityError as exc:
            raise VaultError("That service and username already exist") from exc

    def list(self, query: str = "") -> list[sqlite3.Row]:
        pattern = f"%{query}%"
        return self._db.execute(
            "SELECT id, service, username, website, updated_at FROM credentials "
            "WHERE service LIKE ? OR username LIKE ? ORDER BY service, username",
            (pattern, pattern),
        ).fetchall()

    def get(self, credential_id: int) -> dict[str, object]:
        row = self._db.execute("SELECT * FROM credentials WHERE id = ?", (credential_id,)).fetchone()
        if not row:
            raise VaultError(f"Credential {credential_id} not found")
        result = dict(row)
        result["password"] = _decrypt(self._key, row["password"], f"credential:{credential_id}".encode())
        return result

    def delete(self, credential_id: int) -> None:
        with self._transaction():
            cursor = self._db.execute("DELETE FROM credentials WHERE id = ?", (credential_id,))
            if cursor.rowcount == 0:
                raise VaultError(f"Credential {credential_id} not found")

    def update_password(self, credential_id: int, new_password: str) -> None:
        if not new_password:
            raise VaultError("Password cannot be empty")
        current = self.get(credential_id)
        if current["password"] == new_password:
            raise VaultError("New password must differ from the current password")
        now = _now()
        with self._transaction():
            history = _encrypt(self._key, str(current["password"]), f"history:{credential_id}".encode())
            self._db.execute(
                "INSERT INTO password_history(credential_id, password, replaced_at) VALUES (?, ?, ?)",
                (credential_id, history, now),
            )
            current_encrypted = _encrypt(self._key, new_password, f"credential:{credential_id}".encode())
            self._db.execute(
                "UPDATE credentials SET password = ?, updated_at = ? WHERE id = ?",
                (current_encrypted, now, credential_id),
            )
            limit = self.history_limit
            self._db.execute(
                "DELETE FROM password_history WHERE credential_id = ? AND id NOT IN "
                "(SELECT id FROM password_history WHERE credential_id = ? ORDER BY id DESC LIMIT ?)",
                (credential_id, credential_id, limit),
            )

    def history(self, credential_id: int) -> list[dict[str, object]]:
        self.get(credential_id)
        rows = self._db.execute(
            "SELECT id, password, replaced_at FROM password_history WHERE credential_id = ? ORDER BY id DESC",
            (credential_id,),
        ).fetchall()
        return [
            {
                "id": row["id"],
                "password": _decrypt(self._key, row["password"], f"history:{credential_id}".encode()),
                "replaced_at": row["replaced_at"],
            }
            for row in rows
        ]


def generate_password(length: int = 20, symbols: bool = True) -> str:
    if length < 12:
        raise VaultError("Password length must be at least 12")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append("!@#$%^&*()-_=+")
    if length < len(groups):
        raise VaultError("Password is too short for the selected requirements")
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

