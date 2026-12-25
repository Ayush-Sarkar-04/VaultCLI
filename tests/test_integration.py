import os
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultcli.core import Vault, VaultError, _decrypt, _derive_key, _encrypt


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "test.vault"

    def cli(self, *args, secrets=()):
        # Substitute hidden prompts only in the child process. All CLI parsing,
        # storage and permission checks run normally.
        script = ("import getpass; getpass.getpass = lambda prompt: input(); "
                  "from vaultcli.cli import main; main()")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        return subprocess.run(
            [sys.executable, "-c", script, "--vault", str(self.path), *args],
            input="\n".join(secrets) + "\n", text=True, capture_output=True,
            env=env, cwd=self.root, timeout=30,
        )

    def test_cli_roles_privacy_and_password_rotation(self):
        self.assertEqual(self.cli("init", "--admin", "owner", secrets=["owner-pass", "owner-pass"]).returncode, 0)
        result = self.cli("member", "add", "alice", "--role", "editor",
                          secrets=["owner-pass", "alice-pass", "alice-pass"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.cli("member", "add", "bob", "--role", "viewer",
                                  secrets=["owner-pass", "bob-pass", "bob-pass"]).returncode, 0)
        result = self.cli("--member", "alice", "add", "Private", "alice", "--private",
                          secrets=["alice-pass", "private-secret"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("private-secret", result.stdout + result.stderr)
        result = self.cli("list", secrets=["owner-pass"])
        self.assertNotIn("Private", result.stdout)
        result = self.cli("--member", "bob", "delete", "1", secrets=["bob-pass"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-only", result.stderr)
        result = self.cli("--member", "alice", "passwd", secrets=["alice-pass", "new-pass", "new-pass"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.cli("--member", "alice", "list", secrets=["alice-pass"]).returncode, 0)
        result = self.cli("--member", "alice", "show", "1", "--reveal", secrets=["new-pass"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("private-secret", result.stdout)

    def test_invalid_restore_leaves_active_vault_untouched(self):
        backup = self.root / "backup.vault"
        with Vault.create(self.path, "owner", "owner-pass") as vault:
            ident = vault.add("GitHub", "user", "original")
            vault.backup(backup)
            vault.update_password(ident, "current")
            with closing(sqlite3.connect(backup)) as db, db:
                db.execute("UPDATE credentials SET password = ? WHERE id = ?", (b"bad", ident))
            with self.assertRaises(VaultError):
                vault.restore(backup, "owner-pass")
            self.assertEqual(vault.get(ident)["password"], "current")
            self.assertFalse(self.path.with_name(self.path.name + ".before-restore").exists())

    def test_invalid_private_key_backup_does_not_replace_active(self):
        backup = self.root / "backup.vault"
        with Vault.create(self.path, "owner", "owner-pass") as vault:
            ident = vault.add("Private", "user", "private", private=True)
            vault.backup(backup)
            with closing(sqlite3.connect(backup)) as db, db:
                db.execute("DELETE FROM private_keys WHERE name = 'owner'")
            with self.assertRaises(VaultError):
                vault.restore(backup, "owner-pass")
            self.assertEqual(vault.get(ident)["password"], "private")
            self.assertFalse(self.path.with_name(self.path.name + ".before-restore").exists())

    def legacy_vault(self, break_upgrade=False):
        salt = b"s" * 16
        key = b"k" * 32
        wrapped = _encrypt(_derive_key("owner-pass", salt), key.hex(), b"vault-key-v1")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE metadata (key TEXT PRIMARY KEY, value BLOB NOT NULL);
                CREATE TABLE credentials (id INTEGER PRIMARY KEY, service TEXT NOT NULL COLLATE NOCASE,
                  username TEXT NOT NULL, password BLOB, website TEXT NOT NULL DEFAULT '',
                  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(service, username));
                CREATE TABLE password_history (id INTEGER PRIMARY KEY, credential_id INTEGER NOT NULL
                  REFERENCES credentials(id) ON DELETE CASCADE, password BLOB NOT NULL, replaced_at TEXT NOT NULL);
                CREATE TABLE audit_log (id INTEGER PRIMARY KEY, action TEXT NOT NULL, credential_id INTEGER,
                  occurred_at TEXT NOT NULL);
                CREATE TABLE members (name TEXT PRIMARY KEY COLLATE NOCASE, salt BLOB NOT NULL, wrapped_key BLOB NOT NULL);
            """)
            db.executemany("INSERT INTO metadata VALUES (?, ?)", {
                "format_version": b"1", "admin": b"owner", "salt": salt,
                "wrapped_key": wrapped, "history_limit": b"10",
            }.items())
            db.execute("INSERT INTO credentials VALUES (1, 'GitHub', 'user', ?, '', 'then', 'now')",
                       (_encrypt(key, "current", b"credential:1"),))
            db.execute("INSERT INTO password_history VALUES (1, 1, ?, 'then')",
                       (_encrypt(key, "old", b"history:1"),))
            if break_upgrade:
                db.execute("CREATE TABLE private_keys (unexpected TEXT)")
            member_salt = b"m" * 16
            db.execute("INSERT INTO members VALUES (?, ?, ?)",
                       ("alice", member_salt, _encrypt(_derive_key("alice-pass", member_salt),
                                                       key.hex(), b"member-key-v1:alice")))

    def test_legacy_member_upgrade_preserves_history(self):
        self.legacy_vault()
        with Vault.open(self.path, "alice-pass", "alice") as alice:
            self.assertEqual(alice.role, "editor")
            self.assertEqual(alice.get(1)["password"], "current")
            self.assertEqual(alice.history(1)[0]["password"], "old")
            alice.add("Private", "alice", "secret", private=True)
        with Vault.open(self.path, "owner-pass") as owner:
            self.assertEqual(len(owner.list()), 1)
            owner.delete(1)
            self.assertEqual(owner._db.execute("SELECT COUNT(*) FROM password_history").fetchone()[0], 0)

    def test_failed_migration_rolls_back(self):
        self.legacy_vault(break_upgrade=True)
        with self.assertRaises(VaultError):
            Vault.open(self.path, "owner-pass")
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT value FROM metadata WHERE key = 'format_version'").fetchone()[0], b"1")
            self.assertNotIn("role", [r[1] for r in db.execute("PRAGMA table_info(members)")])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM password_history").fetchone()[0], 1)

    def test_private_transition_cannot_interleave_with_password_update(self):
        with Vault.create(self.path, "owner", "owner-pass") as owner:
            ident = owner.add("Service", "user", "old")
            owner.add_member("alice", "alice-pass", "editor")
            owner._db.execute("PRAGMA busy_timeout = 0")
            with Vault.open(self.path, "alice-pass", "alice") as alice:
                original_get = alice.get

                def try_concurrent_move(credential_id):
                    current = original_get(credential_id)
                    with self.assertRaises(sqlite3.OperationalError):
                        owner.set_scope(credential_id, True)
                    return current

                with patch.object(alice, "get", side_effect=try_concurrent_move):
                    alice.update_password(ident, "new")
                owner.set_scope(ident, True)
                with self.assertRaises(VaultError):
                    alice.update_password(ident, "another")
                blob = owner._db.execute("SELECT password FROM credentials WHERE id = ?", (ident,)).fetchone()[0]
                with self.assertRaises(VaultError):
                    _decrypt(alice._key, blob, f"credential:{ident}".encode())
                self.assertEqual(owner.get(ident)["password"], "new")

    def test_deleted_ids_stay_reserved_after_upgrade(self):
        with Vault.create(self.path, "owner", "owner-pass") as vault:
            ident = vault.add("Old", "user", "secret")
            vault.delete(ident)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE metadata SET value = ? WHERE key = 'format_version'", (b"2",))
            db.execute("DELETE FROM metadata WHERE key = 'next_credential_id'")
        with Vault.open(self.path, "owner-pass") as vault:
            self.assertGreater(vault.add("New", "user", "new"), ident)
        with Vault.open(self.path, "owner-pass") as vault:
            self.assertGreater(vault.add("Another", "user", "new"), ident + 1)

    def test_history_limit_rejects_sqlite_overflow(self):
        with self.assertRaises(VaultError):
            Vault.create(self.path, "owner", "owner-pass", 2**63)
        self.assertFalse(self.path.exists())
        Vault.create(self.path, "owner", "owner-pass").close()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE metadata SET value = ? WHERE key = 'history_limit'", (str(2**63).encode(),))
        with self.assertRaises(VaultError):
            Vault.open(self.path, "owner-pass")


if __name__ == "__main__":
    unittest.main()
