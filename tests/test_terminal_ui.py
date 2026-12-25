import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from vaultcli.cli import _display_width, _shell, _show_credential, _show_shell_help, _table
from vaultcli.core import VaultError


class TerminalUITests(unittest.TestCase):
    def render(self, function, *args):
        output = io.StringIO()
        with redirect_stdout(output):
            function(*args)
        return output.getvalue()

    def test_table_aligns_columns(self):
        output = self.render(_table, ("ID", "SERVICE"), [(1, "GitHub"), (12, "X")], "Empty")
        lines = output.splitlines()
        self.assertEqual(lines[0].index("SERVICE"), lines[2].index("GitHub"))
        self.assertEqual(lines[0].index("SERVICE"), lines[3].index("X"))
        self.assertIn("---", lines[1])

    def test_empty_table_explains_state(self):
        self.assertEqual(self.render(_table, ("ID",), [], "No entries."), "No entries.\n")

    def test_help_groups_commands(self):
        output = self.render(_show_shell_help)
        for label in ("Browse", "Edit", "Tools", "Session", "lock"):
            self.assertIn(label, output)

    def test_wide_and_combining_characters_align(self):
        output = self.render(_table, ("NAME", "ID"), [("界界", 1), ("e\u0301", 2)], "Empty")
        lines = output.splitlines()
        self.assertEqual(_display_width(lines[2].split("1")[0]), 6)
        self.assertEqual(_display_width(lines[3].split("2")[0]), 6)

    def test_table_escapes_controls_and_limits_width(self):
        output = self.render(_table, ("NAME",), [("\x1b[2J\n" + "x" * 100,)], "Empty")
        self.assertNotIn("\x1b", output)
        self.assertIn(r"\x1b", output)
        self.assertIn("...", output)
        self.assertLessEqual(len(output.splitlines()[2]), 48)

    def test_show_escapes_metadata_and_masks_password(self):
        vault = Mock()
        vault.get.return_value = {"service": "Git\x1bHub", "username": "user",
                                  "website": "", "owner": None, "password": "secret"}
        output = self.render(_show_credential, vault, "1", False)
        self.assertIn(r"Git\x1bHub", output)
        self.assertNotIn("secret", output)

    def test_invalid_shell_arguments_do_not_change_vault(self):
        vault = Mock()
        commands = ["delete 1 extra", "scope 1 nonsense", "show 1 --typo",
                    "passwd extra", "backup", "lock extra", "lock"]
        with patch("builtins.input", side_effect=commands):
            output = self.render(_shell, vault)
        self.assertEqual(output.count("Usage:"), 6)
        vault.delete.assert_not_called()
        vault.set_scope.assert_not_called()
        vault.get.assert_not_called()
        vault.backup.assert_not_called()
