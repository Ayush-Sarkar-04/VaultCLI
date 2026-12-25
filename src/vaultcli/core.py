from __future__ import annotations

import os
import secrets
import sqlite3
import string
from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

_SQLITE_MAX_INT = 2**63 - 1

class VaultError(Exception):
    """A safe-to-display vault error."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise VaultError("Master password cannot be empty")
    if not isinstance(salt, bytes) or len(salt) != 16:
        raise VaultError("Invalid password salt")
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024).derive(
        password.encode("utf-8")
    )


def _encrypt(key: bytes, plaintext: str, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)


def _decrypt(key: bytes, payload: bytes, aad: bytes) -> str:
    try:
        return AESGCM(key).decrypt(payload[:12], payload[12:], aad).decode("utf-8")
    except (InvalidTag, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise VaultError("Vault data is corrupted or authentication failed") from exc


class Vault:
    def __init__(self, path: str | Path, key: bytes, connection: sqlite3.Connection,
                 member: str, role: str, private_key: bytes):
        self.path = Path(path)
        self._key = key
        self._db = connection
        self.member = member
        self.role = role
        self.is_admin = role == "admin"
        self._private_key = private_key
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._session_wrap = self._db.execute("SELECT wrapped_key FROM private_keys WHERE name = ?", (member,)).fetchone()[0]

    @classmethod
    def create(cls, path: str | Path, admin: str, password: str, history_limit: int = 10) -> Vault:
        path = Path(path)
        if not admin.strip():
            raise VaultError("Admin username cannot be empty")
        if not 0 <= history_limit <= _SQLITE_MAX_INT:
            raise VaultError("History limit must be between 0 and SQLite's maximum integer")

        if not password:
            raise VaultError("Master password cannot be empty")
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise VaultError(f"Vault already exists: {path}") from exc
        os.close(fd)
        try:
            db = sqlite3.connect(path)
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
                CREATE TABLE audit_log (
                    id INTEGER PRIMARY KEY,
                    action TEXT NOT NULL,
                    credential_id INTEGER,
                    occurred_at TEXT NOT NULL
                );
                CREATE TABLE members (name TEXT PRIMARY KEY COLLATE NOCASE, salt BLOB NOT NULL, wrapped_key BLOB NOT NULL);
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
            cls._upgrade(db)
            private_key = cls._private_key_for(db, admin.strip(), wrapping_key)
            return cls(path, vault_key, db, admin.strip(), "admin", private_key)
        except Exception:
            if "db" in locals():
                db.close()
            path.unlink(missing_ok=True)
            raise

    @classmethod
    def open(cls, path: str | Path, password: str, member: str | None = None) -> Vault:
        path = Path(path)
        if not path.is_file():
            raise VaultError(f"Vault not found: {path}")
        try:
            db = sqlite3.connect(path)
            rows = dict(db.execute("SELECT key, value FROM metadata"))
            if rows.get("format_version") not in (b"1", b"2", b"3"):
                raise VaultError("Unsupported vault format version")
            if not isinstance(rows.get("admin"), bytes) or not isinstance(rows.get("wrapped_key"), bytes):
                raise VaultError("Invalid vault metadata")
            admin_name = rows["admin"].decode()
            if not admin_name.strip() or not 0 <= int(rows["history_limit"]) <= _SQLITE_MAX_INT:
                raise VaultError("Invalid vault metadata")
            is_admin = member is None or member.casefold() == admin_name.casefold()
            if is_admin:
                salt, wrapped, aad = rows["salt"], rows["wrapped_key"], b"vault-key-v1"
            else:
                record = db.execute("SELECT name, salt, wrapped_key FROM members WHERE name = ?", (member,)).fetchone()
                if record is None:
                    raise VaultError("Invalid member credentials")
                salt, wrapped = record[1], record[2]
                aad = ("member-key-v1:" + record[0]).encode()
            wrapping_key = _derive_key(password, salt)
            key = bytes.fromhex(_decrypt(wrapping_key, wrapped, aad))
            if len(key) != 32:
                raise ValueError("Invalid vault key")
            db.execute("PRAGMA journal_mode = DELETE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY, action TEXT NOT NULL, "
                "credential_id INTEGER, occurred_at TEXT NOT NULL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS members (name TEXT PRIMARY KEY COLLATE NOCASE, salt BLOB NOT NULL, wrapped_key BLOB NOT NULL)")
            db.commit()
            cls._upgrade(db)
            name = admin_name if is_admin else record[0]
            role = "admin" if is_admin else db.execute("SELECT role FROM members WHERE name = ?", (name,)).fetchone()[0]
            if role not in ("admin", "editor", "viewer"):
                raise VaultError("Invalid member role")
            private_key = cls._private_key_for(db, name, wrapping_key)
            return cls(path, key, db, name, role, private_key)
        except (sqlite3.Error, KeyError, TypeError, ValueError, VaultError) as exc:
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

    @staticmethod
    def _upgrade(db: sqlite3.Connection) -> None:
        version = db.execute("SELECT value FROM metadata WHERE key = 'format_version'").fetchone()[0]
        if version == b"1":
            Vault._upgrade_v1(db)
        elif version not in (b"2", b"3"):
            raise VaultError("Unsupported vault format version")
        if version == b"3":
            row = db.execute("SELECT value FROM metadata WHERE key = 'next_credential_id'").fetchone()
            try:
                next_id = int(row[0])
            except (TypeError, ValueError) as exc:
                raise VaultError("Invalid credential ID counter") from exc
            highest = db.execute(
                "SELECT MAX(value) FROM (SELECT id AS value FROM credentials "
                "UNION ALL SELECT credential_id AS value FROM audit_log)"
            ).fetchone()[0] or 0
            if not highest < next_id <= _SQLITE_MAX_INT + 1:
                raise VaultError("Invalid credential ID counter")
            return
        try:
            db.execute("BEGIN IMMEDIATE")
            # Include deleted IDs retained in the audit log.
            highest = db.execute(
                "SELECT MAX(value) FROM (SELECT id AS value FROM credentials "
                "UNION ALL SELECT credential_id AS value FROM audit_log)"
            ).fetchone()[0] or 0
            db.execute("INSERT OR REPLACE INTO metadata VALUES ('next_credential_id', ?)",
                       (str(highest + 1).encode(),))
            db.execute("UPDATE metadata SET value = ? WHERE key = 'format_version'", (b"3",))
            db.commit()
        except Exception:
            db.rollback()
            raise

    @staticmethod
    def _upgrade_v1(db: sqlite3.Connection) -> None:
        """Upgrade an authenticated v1 vault. Existing credentials become shared."""
        version = db.execute("SELECT value FROM metadata WHERE key = 'format_version'").fetchone()[0]
        if version == b"2":
            return
        if version != b"1":
            raise VaultError("Unsupported vault format version")
        db.execute("PRAGMA foreign_keys = OFF")
        try:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS members (name TEXT PRIMARY KEY COLLATE NOCASE, salt BLOB NOT NULL, wrapped_key BLOB NOT NULL);
                ALTER TABLE members ADD COLUMN role TEXT NOT NULL DEFAULT 'editor';
                CREATE TABLE private_keys (name TEXT PRIMARY KEY COLLATE NOCASE, wrapped_key BLOB NOT NULL);
                ALTER TABLE audit_log ADD COLUMN owner TEXT;
                CREATE TABLE credentials_new (
                    id INTEGER PRIMARY KEY, service TEXT NOT NULL COLLATE NOCASE,
                    username TEXT NOT NULL, password BLOB, website TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, owner TEXT
                );
                INSERT INTO credentials_new(id, service, username, password, website, created_at, updated_at)
                    SELECT id, service, username, password, website, created_at, updated_at FROM credentials;
                DROP TABLE credentials;
                ALTER TABLE credentials_new RENAME TO credentials;
                CREATE UNIQUE INDEX shared_identity ON credentials(service, username) WHERE owner IS NULL;
                CREATE UNIQUE INDEX private_identity ON credentials(owner, service, username) WHERE owner IS NOT NULL;
                UPDATE metadata SET value = x'32' WHERE key = 'format_version';
                COMMIT;
            """)
        except Exception:
            db.rollback()
            raise
        finally:
            db.execute("PRAGMA foreign_keys = ON")

    @staticmethod
    def _private_key_for(db: sqlite3.Connection, name: str, wrapping_key: bytes) -> bytes:
        aad = ("private-key-v2:" + name).encode()
        row = db.execute("SELECT wrapped_key FROM private_keys WHERE name = ?", (name,)).fetchone()
        if row:
            key = bytes.fromhex(_decrypt(wrapping_key, row[0], aad))
            if len(key) != 32:
                raise VaultError("Invalid private key")
            return key
        if db.execute("SELECT 1 FROM credentials WHERE owner = ? LIMIT 1", (name,)).fetchone():
            raise VaultError("Private key is missing; restore a backup")
        key = secrets.token_bytes(32)
        with db:
            db.execute("INSERT INTO private_keys VALUES (?, ?)", (name, _encrypt(wrapping_key, key.hex(), aad)))
        return key

    def close(self) -> None:
        self._key = b""
        self._private_key = b""
        self._db.close()

    def __enter__(self) -> Vault:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _transaction(self):
        # Take the write lock before permission checks or reading encryption keys.
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

    def _audit(self, action: str, credential_id: int | None = None, owner: str | None = None) -> None:
        self._db.execute(
            "INSERT INTO audit_log(action, credential_id, occurred_at, owner) VALUES (?, ?, ?, ?)",
            (action, credential_id, _now(), owner),
        )

    def _require_admin(self) -> None:
        self._refresh_role()
        if not self.is_admin:
            raise VaultError("Only the vault administrator can manage members or restore backups")

    def _refresh_role(self) -> None:
        wrapped = self._db.execute("SELECT wrapped_key FROM private_keys WHERE name = ?", (self.member,)).fetchone()
        if not wrapped or wrapped[0] != self._session_wrap:
            raise VaultError("Member access changed; unlock the vault again")
        admin = self._db.execute("SELECT value FROM metadata WHERE key = 'admin'").fetchone()[0].decode()
        if self.member == admin:
            role = "admin"
        else:
            row = self._db.execute("SELECT role FROM members WHERE name = ?", (self.member,)).fetchone()
            if not row or row[0] not in ("admin", "editor", "viewer"):
                raise VaultError("Member access has been removed")
            role = row[0]
        self.role = role
        self.is_admin = role == "admin"

    def _require_write(self) -> None:
        self._refresh_role()
        if self.role == "viewer":
            raise VaultError("Viewer accounts are read-only")

    def _entry_key(self, owner: str | None) -> bytes:
        if owner is None:
            return self._key
        if owner != self.member:
            raise VaultError("Credential not found")
        return self._private_key

    def members(self) -> list[str]:
        self._require_admin()
        admin = self._db.execute("SELECT value FROM metadata WHERE key = 'admin'").fetchone()[0].decode()
        return [admin] + [row[0] for row in self._db.execute("SELECT name FROM members ORDER BY name")]

    def member_roles(self) -> list[tuple[str, str]]:
        names = self.members()
        roles = self._db.execute("SELECT name, role FROM members ORDER BY name")
        return [(names[0], "admin")] + [(row[0], row[1]) for row in roles]

    def add_member(self, name: str, password: str, role: str = "editor") -> None:
        self._require_admin()
        name = name.strip()
        if not name or any(existing.casefold() == name.casefold() for existing in self.members()):
            raise VaultError("Member name is empty or already exists")
        if not password:
            raise VaultError("Member password cannot be empty")
        if role not in ("admin", "editor", "viewer"):
            raise VaultError("Invalid member role")
        salt = secrets.token_bytes(16)
        wrapping_key = _derive_key(password, salt)
        wrapped = _encrypt(wrapping_key, self._key.hex(), ("member-key-v1:" + name).encode())
        private = _encrypt(wrapping_key, secrets.token_bytes(32).hex(), ("private-key-v2:" + name).encode())
        with self._transaction():
            self._require_admin()
            if any(existing.casefold() == name.casefold() for existing in self.members()):
                raise VaultError("Member name already exists")
            self._db.execute("INSERT INTO members(name, salt, wrapped_key, role) VALUES (?, ?, ?, ?)", (name, salt, wrapped, role))
            self._db.execute("INSERT INTO private_keys VALUES (?, ?)", (name, private))
            self._audit("member_added")

    def set_role(self, name: str, role: str) -> None:
        self._require_admin()
        if role not in ("admin", "editor", "viewer"):
            raise VaultError("Invalid member role")
        with self._transaction():
            self._require_admin()
            cursor = self._db.execute("UPDATE members SET role = ? WHERE name = ?", (role, name))
            if not cursor.rowcount:
                raise VaultError("Member not found or cannot change vault owner role")
            self._audit("member_role_changed")

    def change_login_password(self, password: str) -> None:
        self._refresh_role()
        if not password:
            raise VaultError("Member password cannot be empty")
        salt = secrets.token_bytes(16)
        wrapping_key = _derive_key(password, salt)
        new_private_key = secrets.token_bytes(32)
        private = _encrypt(wrapping_key, new_private_key.hex(), ("private-key-v2:" + self.member).encode())
        with self._transaction():
            self._refresh_role()
            entries = self._db.execute("SELECT id, password FROM credentials WHERE owner = ?", (self.member,)).fetchall()
            for entry in entries:
                aad = f"credential:{entry['id']}".encode()
                plaintext = _decrypt(self._private_key, entry["password"], aad)
                self._db.execute("UPDATE credentials SET password = ? WHERE id = ?",
                                 (_encrypt(new_private_key, plaintext, aad), entry["id"]))
                versions = self._db.execute("SELECT id, password FROM password_history WHERE credential_id = ?",
                                            (entry["id"],)).fetchall()
                for version in versions:
                    aad = f"history:{entry['id']}".encode()
                    plaintext = _decrypt(self._private_key, version["password"], aad)
                    self._db.execute("UPDATE password_history SET password = ? WHERE id = ?",
                                     (_encrypt(new_private_key, plaintext, aad), version["id"]))
            admin = self._db.execute("SELECT value FROM metadata WHERE key = 'admin'").fetchone()[0].decode()
            if self.member == admin:
                wrapped = _encrypt(wrapping_key, self._key.hex(), b"vault-key-v1")
                self._db.execute("UPDATE metadata SET value = ? WHERE key = 'salt'", (salt,))
                self._db.execute("UPDATE metadata SET value = ? WHERE key = 'wrapped_key'", (wrapped,))
            else:
                wrapped = _encrypt(wrapping_key, self._key.hex(), ("member-key-v1:" + self.member).encode())
                self._db.execute("UPDATE members SET salt = ?, wrapped_key = ? WHERE name = ?",
                                 (salt, wrapped, self.member))
            self._db.execute("UPDATE private_keys SET wrapped_key = ? WHERE name = ?", (private, self.member))
            self._audit("login_password_changed", owner=self.member)
        self._private_key = new_private_key
        self._session_wrap = private

    def remove_member(self, name: str) -> None:
        self._require_admin()
        with self._transaction():
            self._require_admin()
            member = self._db.execute("SELECT name FROM members WHERE name = ?", (name,)).fetchone()
            if not member:
                raise VaultError("Member not found or cannot remove administrator")
            name = member[0]
            if self._db.execute("SELECT 1 FROM credentials WHERE owner = ? LIMIT 1", (name,)).fetchone():
                raise VaultError("Member has private credentials; have them remove those entries first")
            cursor = self._db.execute("DELETE FROM members WHERE name = ?", (name,))
            if not cursor.rowcount:
                raise VaultError("Member not found or cannot remove administrator")
            self._db.execute("DELETE FROM private_keys WHERE name = ?", (name,))
            self._audit("member_removed")

    def health(self) -> list[dict[str, object]]:
        entries = [(row["id"], row["service"], self.get(row["id"])["password"]) for row in self.list()]
        counts = Counter(password for _, _, password in entries)
        return [
            {"id": ident, "service": service, "weak": password_is_weak(password),
             "reused": counts[password] > 1}
            for ident, service, password in entries
        ]

    @property
    def history_limit(self) -> int:
        row = self._db.execute("SELECT value FROM metadata WHERE key = 'history_limit'").fetchone()
        try:
            limit = int(row[0])
        except (TypeError, ValueError) as exc:
            raise VaultError("Invalid history limit") from exc
        if not 0 <= limit <= _SQLITE_MAX_INT:
            raise VaultError("Invalid history limit")
        return limit

    def add(self, service: str, username: str, password: str, website: str = "", private: bool = False) -> int:
        if not service.strip() or not username.strip() or not password:
            raise VaultError("Service, username, and password are required")
        now = _now()
        try:
            with self._transaction():
                self._require_write()
                owner = self.member if private else None
                credential_id = int(self._db.execute(
                    "SELECT value FROM metadata WHERE key = 'next_credential_id'"
                ).fetchone()[0])
                if not 1 <= credential_id <= _SQLITE_MAX_INT:
                    raise VaultError("Credential ID space exhausted or invalid")
                self._db.execute("UPDATE metadata SET value = ? WHERE key = 'next_credential_id'",
                                 (str(credential_id + 1).encode(),))
                self._db.execute(
                    "INSERT INTO credentials(id, service, username, website, created_at, updated_at, owner) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (credential_id, service.strip(), username.strip(), website.strip(), now, now, owner),
                )
                encrypted = _encrypt(self._entry_key(owner), password, f"credential:{credential_id}".encode())
                self._db.execute("UPDATE credentials SET password = ? WHERE id = ?", (encrypted, credential_id))
                self._audit("credential_added", credential_id, owner)
            return credential_id
        except sqlite3.IntegrityError as exc:
            raise VaultError("That service and username already exist") from exc

    def list(self, query: str = "") -> list[sqlite3.Row]:
        self._refresh_role()
        pattern = f"%{query}%"
        return self._db.execute(
            "SELECT id, service, username, website, updated_at, owner FROM credentials "
            "WHERE (owner IS NULL OR owner = ?) AND (service LIKE ? OR username LIKE ?) ORDER BY service, username",
            (self.member, pattern, pattern),
        ).fetchall()

    def get(self, credential_id: int) -> dict[str, object]:
        self._refresh_role()
        row = self._db.execute("SELECT * FROM credentials WHERE id = ?", (credential_id,)).fetchone()
        if not row or (row["owner"] is not None and row["owner"] != self.member):
            raise VaultError(f"Credential {credential_id} not found")
        result = dict(row)
        result["password"] = _decrypt(self._entry_key(row["owner"]), row["password"], f"credential:{credential_id}".encode())
        return result

    def delete(self, credential_id: int) -> None:
        with self._transaction():
            self._require_write()
            current = self.get(credential_id)
            cursor = self._db.execute("DELETE FROM credentials WHERE id = ?", (credential_id,))
            if cursor.rowcount == 0:
                raise VaultError(f"Credential {credential_id} not found")
            self._audit("credential_deleted", credential_id, current["owner"])

    def set_scope(self, credential_id: int, private: bool) -> None:
        """Move a visible credential and its history between shared and own private storage."""
        try:
            with self._transaction():
                self._require_write()
                current = self.get(credential_id)
                owner = self.member if private else None
                if current["owner"] == owner:
                    return
                history = self.history(credential_id)
                key = self._entry_key(owner)
                self._db.execute(
                    "UPDATE credentials SET owner = ?, password = ?, updated_at = ? WHERE id = ?",
                    (owner, _encrypt(key, str(current["password"]), f"credential:{credential_id}".encode()),
                     _now(), credential_id),
                )
                for item in history:
                    self._db.execute("UPDATE password_history SET password = ? WHERE id = ?",
                                     (_encrypt(key, str(item["password"]), f"history:{credential_id}".encode()), item["id"]))
                self._audit("credential_scope_changed", credential_id, self.member if private else None)
        except sqlite3.IntegrityError as exc:
            raise VaultError("That service and username already exist in the destination") from exc

    def update_password(self, credential_id: int, new_password: str) -> None:
        if not new_password:
            raise VaultError("Password cannot be empty")
        now = _now()
        with self._transaction():
            self._require_write()
            current = self.get(credential_id)
            key = self._entry_key(current["owner"])
            if current["password"] == new_password:
                raise VaultError("New password must differ from the current password")
            history = _encrypt(key, str(current["password"]), f"history:{credential_id}".encode())
            self._db.execute(
                "INSERT INTO password_history(credential_id, password, replaced_at) VALUES (?, ?, ?)",
                (credential_id, history, now),
            )
            current_encrypted = _encrypt(key, new_password, f"credential:{credential_id}".encode())
            self._db.execute(
                "UPDATE credentials SET password = ?, updated_at = ? WHERE id = ?",
                (current_encrypted, now, credential_id),
            )
            self._audit("password_changed", credential_id, current["owner"])
            limit = self.history_limit
            self._db.execute(
                "DELETE FROM password_history WHERE credential_id = ? AND id NOT IN "
                "(SELECT id FROM password_history WHERE credential_id = ? ORDER BY id DESC LIMIT ?)",
                (credential_id, credential_id, limit),
            )

    def history(self, credential_id: int) -> list[dict[str, object]]:
        current = self.get(credential_id)
        key = self._entry_key(current["owner"])
        rows = self._db.execute(
            "SELECT id, password, replaced_at FROM password_history WHERE credential_id = ? ORDER BY id DESC",
            (credential_id,),
        ).fetchall()
        return [
            {
                "id": row["id"],
                "password": _decrypt(key, row["password"], f"history:{credential_id}".encode()),
                "replaced_at": row["replaced_at"],
            }
            for row in rows
        ]

    def audit_log(self, limit: int = 100) -> list[sqlite3.Row]:
        self._refresh_role()
        if not 1 <= limit <= 1000:
            raise VaultError("Audit limit must be between 1 and 1000")
        return self._db.execute(
            "SELECT action, credential_id, occurred_at FROM audit_log WHERE owner IS NULL OR owner = ? ORDER BY id DESC LIMIT ?",
            (self.member, limit)
        ).fetchall()

    def backup(self, destination: str | Path) -> Path:
        self._refresh_role()
        destination = Path(destination)
        if destination.resolve() == self.path.resolve():
            raise VaultError("Backup destination must differ from the active vault")
        if destination.exists():
            raise VaultError(f"Backup already exists: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(destination)) as backup_db:
            self._db.backup(backup_db)
        with closing(sqlite3.connect(destination)) as check_db:
            if check_db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise VaultError("Backup integrity check failed")
        with self._transaction():
            self._audit("backup_created")
        return destination

    def restore(self, source: str | Path, password: str) -> Path:
        self._require_admin()
        source = Path(source)
        if not source.is_file() or source.samefile(self.path):
            raise VaultError("Backup file not found or is the active vault")
        safety_path = self.path.with_name(self.path.name + ".before-restore")
        try:
            # Validate a consistent snapshot before touching the active vault.
            with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as source_db:
                with closing(sqlite3.connect(":memory:")) as snapshot:
                    source_db.backup(snapshot)
                    snapshot.row_factory = sqlite3.Row
                    if snapshot.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise VaultError("Backup integrity check failed")
                    if snapshot.execute("PRAGMA foreign_key_check").fetchone():
                        raise VaultError("Backup contains broken references")
                    rows = dict(snapshot.execute("SELECT key, value FROM metadata"))
                    if rows.get("format_version") not in (b"1", b"2", b"3"):
                        raise VaultError("Unsupported vault format version")
                    wrapping_key = _derive_key(password, rows["salt"])
                    key = bytes.fromhex(_decrypt(wrapping_key, rows["wrapped_key"], b"vault-key-v1"))
                    if len(key) != 32 or not 0 <= int(rows["history_limit"]) <= _SQLITE_MAX_INT:
                        raise VaultError("Invalid backup metadata")
                    admin_name = rows["admin"].decode()
                    if not admin_name.strip():
                        raise VaultError("Invalid backup administrator")
                    snapshot.execute("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY, action TEXT NOT NULL, "
                                     "credential_id INTEGER, occurred_at TEXT NOT NULL)")
                    snapshot.commit()
                    self._upgrade(snapshot)
                    private_key = self._private_key_for(snapshot, admin_name, wrapping_key)
                    members = {admin_name}
                    for member in snapshot.execute("SELECT name, salt, wrapped_key, role FROM members"):
                        if (not member["name"] or member["name"] in members or member["role"] not in ("admin", "editor", "viewer")
                                or len(member["salt"]) != 16 or len(member["wrapped_key"]) != 92):
                            raise VaultError("Invalid backup member data")
                        members.add(member["name"])
                    private_owners = {r[0] for r in snapshot.execute("SELECT name FROM private_keys")}
                    for entry in snapshot.execute("SELECT id, owner, password FROM credentials"):
                        owner = entry["owner"]
                        if owner is not None and (owner not in members or owner not in private_owners):
                            raise VaultError("Backup is missing a private key")
                        if not isinstance(entry["password"], bytes) or len(entry["password"]) < 28:
                            raise VaultError("Invalid backup credential")
                        if owner in (None, admin_name):
                            entry_key = key if owner is None else private_key
                            _decrypt(entry_key, entry["password"], f"credential:{entry['id']}".encode())
                    for item in snapshot.execute("SELECT h.credential_id, h.password, c.id, c.owner FROM password_history h "
                                                 "LEFT JOIN credentials c ON c.id = h.credential_id"):
                        if item["id"] is None or not isinstance(item["password"], bytes) or len(item["password"]) < 28:
                            raise VaultError("Invalid backup history")
                        if item["owner"] in (None, admin_name):
                            entry_key = key if item["owner"] is None else private_key
                            _decrypt(entry_key, item["password"], f"history:{item['credential_id']}".encode())
                    snapshot.execute("INSERT INTO audit_log(action, credential_id, occurred_at, owner) VALUES (?, NULL, ?, NULL)",
                                     ("backup_restored", _now()))
                    snapshot.commit()
                    session_wrap = snapshot.execute("SELECT wrapped_key FROM private_keys WHERE name = ?", (admin_name,)).fetchone()[0]
                    try:
                        safety_path.touch(mode=0o600, exist_ok=False)
                    except FileExistsError as exc:
                        raise VaultError(f"Safety backup already exists: {safety_path}") from exc
                    with closing(sqlite3.connect(safety_path)) as safety_db:
                        self._db.backup(safety_db)
                    snapshot.backup(self._db)
            self._key, self._private_key, self._session_wrap = key, private_key, session_wrap
            self.member, self.role, self.is_admin = admin_name, "admin", True
            return safety_path
        except (sqlite3.Error, KeyError, TypeError, ValueError, OSError) as exc:
            raise VaultError("Backup restore failed. Any safety copy has been retained.") from exc


def password_is_weak(password: str) -> bool:
    """A local heuristic, not a guarantee of password strength."""
    common = ("password", "qwerty", "letmein", "123456", "admin")
    return len(password) < 12 or len(set(password)) < 6 or any(word in password.casefold() for word in common)


def generate_password(length: int = 20, symbols: bool = True) -> str:
    if length < 12:
        raise VaultError("Password length must be at least 12")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append("!@#$%^&*()-_=+")
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

