import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultcli.cli import _parser, _shell, run
from vaultcli.core import Vault, VaultError, generate_password


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "test.vault"

    def tearDown(self):
        self.temp.cleanup()

    def test_password_update_creates_encrypted_limited_history(self):
        with Vault.create(self.path, "admin", "correct horse battery staple", history_limit=2) as vault:
            credential_id = vault.add("Instagram", "person@example.com", "first-password")
            vault.update_password(credential_id, "second-password")
            vault.update_password(credential_id, "third-password")
            vault.update_password(credential_id, "current-password")
            self.assertEqual(vault.get(credential_id)["password"], "current-password")
            self.assertEqual(
                [item["password"] for item in vault.history(credential_id)],
                ["third-password", "second-password"],
            )

        raw = self.path.read_bytes()
        for plaintext in (b"first-password", b"second-password", b"third-password", b"current-password"):
            self.assertNotIn(plaintext, raw)

    def test_wrong_master_password_is_rejected(self):
        Vault.create(self.path, "admin", "right-password").close()
        with self.assertRaises(VaultError):
            Vault.open(self.path, "wrong-password")

    def test_vault_reopens_with_correct_master_password(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("GitHub", "person@example.com", "saved-password")
        with Vault.open(self.path, "master-password") as vault:
            self.assertEqual(vault.get(credential_id)["password"], "saved-password")

    def test_corrupted_ciphertext_is_rejected(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("GitHub", "person@example.com", "saved-password")
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE credentials SET password = ? WHERE id = ?", (b"corrupt", credential_id))
        with Vault.open(self.path, "master-password") as vault:
            with self.assertRaises(VaultError):
                vault.get(credential_id)

    def test_failed_history_write_preserves_current_password(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("GitHub", "person@example.com", "current-password")
            vault._db.execute(
                "CREATE TRIGGER reject_history BEFORE INSERT ON password_history "
                "BEGIN SELECT RAISE(ABORT, 'test failure'); END"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                vault.update_password(credential_id, "replacement-password")
            self.assertEqual(vault.get(credential_id)["password"], "current-password")
            self.assertEqual(vault.history(credential_id), [])

    def test_zero_history_limit_retains_nothing(self):
        with Vault.create(self.path, "admin", "master-password", history_limit=0) as vault:
            credential_id = vault.add("GitHub", "person@example.com", "first-password")
            vault.update_password(credential_id, "second-password")
            self.assertEqual(vault.history(credential_id), [])

    def test_unsupported_format_is_rejected(self):
        Vault.create(self.path, "admin", "master-password").close()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE metadata SET value = ? WHERE key = 'format_version'", (b"99",))
        with self.assertRaisesRegex(VaultError, "Unsupported vault format"):
            Vault.open(self.path, "master-password")

    def test_failed_duplicate_insert_does_not_damage_existing_record(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("GitHub", "person@example.com", "original-password")
            with self.assertRaises(VaultError):
                vault.add("github", "person@example.com", "other-password")
            self.assertEqual(vault.get(credential_id)["password"], "original-password")

    def test_generated_password_has_required_groups(self):
        value = generate_password(24)
        self.assertEqual(len(value), 24)
        self.assertTrue(any(c.islower() for c in value))
        self.assertTrue(any(c.isupper() for c in value))
        self.assertTrue(any(c.isdigit() for c in value))
        self.assertTrue(any(not c.isalnum() for c in value))

    def test_database_integrity(self):
        Vault.create(self.path, "admin", "master-password").close()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "delete")

    def test_shell_reuses_unlocked_vault_until_lock(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("Instagram", "person@example.com", "current-password")
            with patch("builtins.input", side_effect=["list", "show 1", "lock"]), patch(
                "builtins.print"
            ) as output:
                _shell(vault)
            rendered = "\n".join(" ".join(map(str, call.args)) for call in output.call_args_list)
            self.assertIn("Instagram", rendered)
            self.assertIn("Password: ********", rendered)
            self.assertIn("Vault locked", rendered)

    def test_shell_accepts_prompt_prefixed_show_by_service(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("Instagram", "person@example.com", "current-password")
            with patch("builtins.input", side_effect=["vault> show Instagram", "lock"]), patch(
                "builtins.print"
            ) as output:
                _shell(vault)
            rendered = "\n".join(" ".join(map(str, call.args)) for call in output.call_args_list)
            self.assertIn("Service:  Instagram", rendered)
            self.assertIn("Password: ********", rendered)

    def test_delete_removes_credential_and_history(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("Instagram", "person@example.com", "first-password")
            vault.update_password(credential_id, "second-password")
            vault.delete(credential_id)
            with self.assertRaises(VaultError):
                vault.get(credential_id)
            with self.assertRaises(VaultError):
                vault.history(credential_id)
            self.assertEqual(
                vault._db.execute("SELECT COUNT(*) FROM password_history WHERE credential_id = ?", (credential_id,)).fetchone()[0],
                0,
            )

    def test_delete_missing_credential_reports_error(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            with self.assertRaisesRegex(VaultError, "not found"):
                vault.delete(999)

    def test_one_command_show_accepts_service_name(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("Instagram", "person@example.com", "current-password")
        args = _parser().parse_args(["--vault", str(self.path), "show", "Instagram"])
        with patch("vaultcli.cli._password", return_value="master-password"), patch("builtins.print") as output:
            run(args)
        rendered = "\n".join(" ".join(map(str, call.args)) for call in output.call_args_list)
        self.assertIn("Service:  Instagram", rendered)
        self.assertIn("Password: ********", rendered)

    def test_one_command_show_rejects_ambiguous_service_name(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("Instagram", "one@example.com", "first-password")
            vault.add("Instagram", "two@example.com", "second-password")
        args = _parser().parse_args(["--vault", str(self.path), "show", "Instagram"])
        with patch("vaultcli.cli._password", return_value="master-password"):
            with self.assertRaisesRegex(VaultError, "exactly one"):
                run(args)

    def test_backup_restore_and_audit(self):
        backup = self.path.with_name("backup.vault")
        with Vault.create(self.path, "admin", "master-password") as vault:
            credential_id = vault.add("GitHub", "person@example.com", "original-password")
            vault.backup(backup)
            vault.update_password(credential_id, "new-password")
            safety = vault.restore(backup, "master-password")
            self.assertTrue(safety.is_file())
            self.assertEqual(vault.get(credential_id)["password"], "original-password")
            self.assertEqual(vault.audit_log(1)[0]["action"], "backup_restored")
        with Vault.open(safety, "master-password") as vault:
            self.assertEqual(vault.get(credential_id)["password"], "new-password")
        self.assertNotIn(b"original-password", backup.read_bytes())

    def test_restore_preserves_existing_safety_copy_and_rejects_wrong_password(self):
        backup = self.path.with_name("backup.vault")
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("GitHub", "person@example.com", "original-password")
            vault.backup(backup)
            safety = self.path.with_name(self.path.name + ".before-restore")
            safety.write_bytes(b"existing safety copy")
            with self.assertRaises(VaultError):
                vault.restore(backup, "wrong-password")
            with self.assertRaises(VaultError):
                vault.restore(backup, "master-password")
            self.assertEqual(safety.read_bytes(), b"existing safety copy")
            self.assertEqual(vault.get(1)["password"], "original-password")

    def test_health_detects_weak_and_reused_without_returning_secrets(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("One", "a", "password123")
            vault.add("Two", "b", "password123")
            vault.add("Three", "c", "x7B!m9Q@z4R#s2")
            report = vault.health()
            by_service = {row["service"]: row for row in report}
            self.assertTrue(by_service["One"]["weak"])
            self.assertTrue(by_service["Two"]["reused"])
            self.assertFalse(by_service["Three"]["weak"])
            self.assertFalse(by_service["Three"]["reused"])
            self.assertNotIn("password123", str(report))

    def test_member_login_and_admin_boundaries(self):
        backup = self.path.with_name("backup.vault")
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add("GitHub", "person", "secret-value")
            vault.add_member("alice", "alice-password")
            self.assertEqual(vault.members(), ["admin", "alice"])
            with self.assertRaises(VaultError):
                vault.add_member("ALICE", "other")
            vault.backup(backup)
        self.assertNotIn(b"alice-password", self.path.read_bytes())
        with self.assertRaises(VaultError):
            Vault.open(self.path, "master-password", "alice")
        with self.assertRaises(VaultError):
            Vault.open(self.path, "alice-password")
        with Vault.open(self.path, "alice-password", "alice") as vault:
            self.assertFalse(vault.is_admin)
            self.assertEqual(vault.get(1)["password"], "secret-value")
            for operation in (lambda: vault.add_member("bob", "pw"),
                              lambda: vault.remove_member("alice"),
                              lambda: vault.restore(backup, "master-password")):
                with self.assertRaisesRegex(VaultError, "administrator"):
                    operation()
        with Vault.open(self.path, "master-password", "admin") as vault:
            vault.remove_member("alice")
        with self.assertRaises(VaultError):
            Vault.open(self.path, "alice-password", "alice")

    def test_legacy_vault_gets_member_table_after_admin_unlock(self):
        Vault.create(self.path, "admin", "master-password").close()
        with sqlite3.connect(self.path) as db:
            db.execute("DROP TABLE members")
        with Vault.open(self.path, "master-password") as vault:
            vault.add_member("alice", "alice-password")
        with Vault.open(self.path, "alice-password", "alice") as vault:
            self.assertEqual(vault.member, "alice")

    def test_member_cli_uses_selected_login(self):
        with Vault.create(self.path, "admin", "master-password") as vault:
            vault.add_member("alice", "alice-password")
        args = _parser().parse_args(["--vault", str(self.path), "--member", "alice", "health"])
        with patch("vaultcli.cli._password", return_value="alice-password"), patch("builtins.print") as output:
            run(args)
        self.assertTrue(output.called)


if __name__ == "__main__":
    unittest.main()

