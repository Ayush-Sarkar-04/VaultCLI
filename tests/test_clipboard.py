import hashlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from vaultcli.clipboard import _clear_if_unchanged, copy_with_clear


class ClipboardTests(unittest.TestCase):
    def setUp(self):
        self.clipboard = SimpleNamespace(copy=Mock(), paste=Mock(return_value="secret"))
        modules = patch.dict(sys.modules, {"pyperclip": self.clipboard})
        modules.start()
        self.addCleanup(modules.stop)

    def test_digest_is_sent_over_stdin_not_in_arguments(self):
        digest = hashlib.sha256(b"secret").hexdigest()
        with patch("vaultcli.clipboard.subprocess.Popen") as spawn:
            copy_with_clear("secret", 10)
        self.clipboard.copy.assert_called_once_with("secret")
        args, kwargs = spawn.call_args
        self.assertNotIn(digest, args[0])
        self.assertEqual(kwargs["stdin"], -1)  # subprocess.PIPE
        spawn.return_value.stdin.write.assert_called_once_with(digest.encode("ascii"))
        spawn.return_value.stdin.__exit__.assert_called_once()

    def test_failed_helper_clears_only_our_value(self):
        with patch("vaultcli.clipboard.subprocess.Popen", side_effect=OSError("failed")):
            with self.assertRaisesRegex(RuntimeError, "clipboard cleared"):
                copy_with_clear("secret", 10)
        self.assertEqual([call.args[0] for call in self.clipboard.copy.call_args_list], ["secret", ""])

    def test_changed_clipboard_is_preserved(self):
        self.clipboard.paste.return_value = "other"
        digest = hashlib.sha256(b"secret").hexdigest()
        self.assertFalse(_clear_if_unchanged(digest))
        self.clipboard.copy.assert_not_called()
