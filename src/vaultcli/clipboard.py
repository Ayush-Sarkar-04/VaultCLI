from __future__ import annotations

import hashlib
import subprocess
import sys


def _clear_if_unchanged(expected_digest: str) -> bool:
    import pyperclip

    try:
        current = pyperclip.paste()
        if hashlib.sha256(current.encode()).hexdigest() == expected_digest:
            pyperclip.copy("")
            return True
    except Exception:
        pass
    return False


def copy_with_clear(value: str, timeout: int) -> None:
    if timeout < 1:
        raise ValueError("Clipboard timeout must be positive")
    try:
        import pyperclip

        pyperclip.copy(value)
    except Exception as exc:
        raise RuntimeError("No supported clipboard provider is available") from exc

    digest = hashlib.sha256(value.encode()).hexdigest()
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "vaultcli.clipboard", str(timeout)],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        # Keep the digest out of process arguments.
        with process.stdin:
            process.stdin.write(digest.encode("ascii"))
    except (OSError, ValueError) as exc:
        cleared = _clear_if_unchanged(digest)
        message = ("Clipboard clearing could not be scheduled; clipboard cleared"
                   if cleared else "Clipboard clearing could not be scheduled; clear it manually")
        raise RuntimeError(message) from exc


def _clear_after(timeout: int, expected_digest: str) -> None:
    import time

    time.sleep(timeout)
    _clear_if_unchanged(expected_digest)


if __name__ == "__main__":
    _clear_after(int(sys.argv[1]), sys.stdin.read())
