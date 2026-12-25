from __future__ import annotations

import argparse
import getpass
import shlex
import sqlite3
import sys
import unicodedata
import warnings
from pathlib import Path

from .clipboard import copy_with_clear
from .core import Vault, VaultError, generate_password


def _secret(prompt: str) -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning as exc:
        raise VaultError("A terminal with hidden password input is required") from exc


def _password(confirm: bool = False, prompt: str = "Master password: ") -> str:
    value = _secret(prompt)
    confirmation = "Confirm member password: " if prompt == "New member password: " else "Confirm master password: "
    if confirm and value != _secret(confirmation):
        raise VaultError("Passwords do not match")
    return value


def _resolve_id(vault: Vault, identifier: str) -> int:
    try:
        return int(identifier)
    except ValueError:
        matches = [row for row in vault.list() if row["service"].casefold() == identifier.casefold()]
        if len(matches) != 1:
            raise VaultError("Service name must match exactly one entry; use its numeric ID instead")
        return matches[0]["id"]


def _terminal_text(value: object) -> str:
    # Escape control and formatting characters supplied by vault entries.
    return "".join(
        ascii(char)[1:-1] if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char
        for char in str(value)
    )


def _display_width(value: str) -> int:
    return sum(0 if unicodedata.combining(char) else
               2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1 for char in value)


def _shorten(value: str, width: int) -> str:
    if _display_width(value) <= width:
        return value
    result = ""
    for char in value:
        if _display_width(result + char) > width - 3:
            break
        result += char
    return result + "..."


def _table(headers: tuple[str, ...], rows, empty: str) -> None:
    rows = [tuple(_shorten(_terminal_text(value), 48) for value in row) for row in rows]
    if not rows:
        print(empty)
        return
    widths = [max(_display_width(header), *(_display_width(row[i]) for row in rows))
              for i, header in enumerate(headers)]

    def padded_row(row):
        return "  ".join(value + " " * (width - _display_width(value))
                         for value, width in zip(row, widths)).rstrip()

    print(padded_row(headers))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print(padded_row(row))


def _show_credential(vault: Vault, identifier: str, reveal: bool) -> None:
    item = vault.get(_resolve_id(vault, identifier))
    print(f"Service:  {_terminal_text(item['service'])}")
    print(f"Username: {_terminal_text(item['username'])}")
    print(f"Website:  {_terminal_text(item['website'])}")
    print(f"Scope:    {'Private' if item['owner'] else 'Shared'}")
    print(f"Password: {_terminal_text(item['password']) if reveal else '********'}")


def _list_credentials(vault: Vault, query: str = "") -> None:
    _table(
        ("ID", "SERVICE", "USERNAME", "WEBSITE", "UPDATED", "SCOPE"),
        ((row["id"], row["service"], row["username"], row["website"] or "-",
          row["updated_at"], "Private" if row["owner"] else "Shared") for row in vault.list(query)),
        "No matching credentials." if query else "No credentials yet. Use 'add' to create one.",
    )


def _show_shell_help() -> None:
    print("""Vault commands

  Browse    list [query]             show ID|SERVICE [--reveal]
            history ID [--reveal]    health [ID]
  Edit      add SERVICE USERNAME [--private]
            edit ID                  delete ID
            scope ID private|shared  passwd
  Tools     copy ID [timeout]        generate [length]
            audit [limit]            backup PATH
            restore PATH
  Session   help                     lock

Use quotes for names containing spaces. Passwords stay hidden unless revealed.""")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vault", description="Portable encrypted password vault")
    parser.add_argument("--vault", type=Path, default=Path("vault.db"), help="vault file (default: vault.db)")
    parser.add_argument("--member", help="member name (default: vault administrator)")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a vault")
    init.add_argument("--admin", required=True)
    init.add_argument("--history-limit", type=int, default=10)

    add = sub.add_parser("add", help="add a credential")
    add.add_argument("service")
    add.add_argument("username")
    add.add_argument("--website", default="")
    add.add_argument("--generate", action="store_true")
    add.add_argument("--private", action="store_true", help="encrypt for the current member only")

    listing = sub.add_parser("list", help="list credentials")
    listing.add_argument("--query", default="")

    show = sub.add_parser("show", help="show a credential")
    show.add_argument("id", help="credential ID or service name")
    show.add_argument("--reveal", action="store_true")

    delete = sub.add_parser("delete", help="delete a credential and its password history")
    delete.add_argument("id", type=int)
    scope = sub.add_parser("scope", help="move a credential between private and shared storage")
    scope.add_argument("id", type=int)
    scope.add_argument("scope", choices=("private", "shared"))

    audit = sub.add_parser("audit", help="show recent vault changes")
    audit.add_argument("--limit", type=int, default=100)
    sub.add_parser("backup", help="create an encrypted vault backup").add_argument("destination")
    sub.add_parser("restore", help="restore an encrypted vault backup").add_argument("source")

    edit = sub.add_parser("edit-password", help="replace a password and archive the old one")
    edit.add_argument("id", type=int)
    edit.add_argument("--generate", action="store_true")

    history = sub.add_parser("history", help="show password history")
    history.add_argument("id", type=int)
    history.add_argument("--reveal", action="store_true")

    copy = sub.add_parser("copy", help="copy a password and clear it later")
    copy.add_argument("id", type=int)
    copy.add_argument("--history", type=int, metavar="VERSION")
    copy.add_argument("--timeout", type=int, default=30)

    generate = sub.add_parser("generate", help="generate secure passwords")
    generate.add_argument("--length", type=int, default=20)
    generate.add_argument("--no-symbols", action="store_true")
    generate.add_argument("--count", type=int, default=1)
    sub.add_parser("shell", help="unlock once and run commands interactively")
    sub.add_parser("passwd", help="change your login password")
    health = sub.add_parser("health", help="check current passwords for weakness and reuse")
    health.add_argument("id", nargs="?", type=int, help="optional credential ID")
    member = sub.add_parser("member", help="manage member logins as administrator")
    member_sub = member.add_subparsers(dest="member_command", required=True)
    member_sub.add_parser("list")
    member_add = member_sub.add_parser("add")
    member_add.add_argument("name")
    member_add.add_argument("--role", choices=("admin", "editor", "viewer"), default="editor")
    member_sub.add_parser("remove").add_argument("name")
    role = member_sub.add_parser("role", help="change a member's role")
    role.add_argument("name")
    role.add_argument("role", choices=("admin", "editor", "viewer"))
    return parser


def _validate_shell_args(command: str, values: list[str]) -> None:
    # Validate before executing commands that change the vault.
    usage = {
        "help": (0, 0, "help"), "lock": (0, 0, "lock"),
        "exit": (0, 0, "exit"), "quit": (0, 0, "quit"),
        "show": (1, 2, "show ID|SERVICE [--reveal]"),
        "add": (2, 3, "add SERVICE USERNAME [--private]"),
        "edit": (1, 1, "edit ID"), "delete": (1, 1, "delete ID"),
        "scope": (2, 2, "scope ID private|shared"),
        "passwd": (0, 0, "passwd"), "audit": (0, 1, "audit [limit]"),
        "health": (0, 1, "health [ID]"), "backup": (1, 1, "backup PATH"),
        "restore": (1, 1, "restore PATH"), "history": (1, 2, "history ID [--reveal]"),
        "copy": (1, 2, "copy ID [timeout]"), "generate": (0, 1, "generate [length]"),
    }
    if command not in usage:
        return
    minimum, maximum, syntax = usage[command]
    valid = minimum <= len(values) <= maximum
    if command in {"show", "history"} and len(values) == 2:
        valid = valid and values[1] == "--reveal"
    if command == "add" and len(values) == 3:
        valid = valid and values[2] == "--private"
    if command == "scope" and len(values) == 2:
        valid = valid and values[1] in {"private", "shared"}
    if not valid:
        raise VaultError(f"Usage: {syntax}")


def _shell(vault: Vault) -> None:
    print("Vault unlocked. Type 'help' for commands or 'lock' to finish.")
    while True:
        try:
            line = input("vault> ").strip()
            # Accept copied terminal transcripts that include the displayed prompt.
            if line.startswith("vault>"):
                line = line[len("vault>"):].lstrip()
            parts = shlex.split(line)
        except (EOFError, KeyboardInterrupt):
            print("\nVault locked")
            return
        except ValueError as exc:
            print(f"Error: {_terminal_text(exc)}")
            continue
        if not parts:
            continue
        command, *values = parts
        try:
            _validate_shell_args(command, values)
            if command in {"lock", "exit", "quit"}:
                print("Vault locked")
                return
            if command == "help":
                _show_shell_help()
            elif command == "list":
                _list_credentials(vault, " ".join(values))
            elif command == "show" and values:
                _show_credential(vault, values[0], "--reveal" in values[1:])
            elif command == "add" and len(values) >= 2:
                vault._require_write()
                if any(value != "--private" for value in values[2:]):
                    raise VaultError("Usage: add SERVICE USERNAME [--private]")
                credential_id = vault.add(values[0], values[1], _password(prompt="Credential password: "),
                                          private="--private" in values[2:])
                print(f"Added credential {credential_id}")
                _warn_health(vault, credential_id)
            elif command == "edit" and values:
                vault._require_write()
                vault.update_password(int(values[0]), _password(prompt="New credential password: "))
                print("Password updated; previous password archived")
                _warn_health(vault, int(values[0]))
            elif command == "delete" and values:
                vault.delete(int(values[0]))
                print(f"Deleted credential {values[0]} and its password history")
            elif command == "scope" and len(values) == 2 and values[1] in ("private", "shared"):
                vault.set_scope(int(values[0]), values[1] == "private")
                print("Credential scope updated")
            elif command == "passwd":
                vault.change_login_password(_new_login_password())
                print("Login password changed")
            elif command == "audit":
                _print_audit(vault, int(values[0]) if values else 100)
            elif command == "health":
                _print_health(vault, int(values[0]) if values else None)
            elif command == "backup" and values:
                print(f"Encrypted backup created: {_terminal_text(vault.backup(values[0]))}")
            elif command == "restore" and values:
                _restore(vault, values[0])
            elif command == "history" and values:
                reveal = "--reveal" in values[1:]
                for version, item in enumerate(vault.history(int(values[0])), 1):
                    password = _terminal_text(item["password"]) if reveal else "********"
                    print(f"{version}: {password}  replaced {_terminal_text(item['replaced_at'])}")
            elif command == "copy" and values:
                timeout = int(values[1]) if len(values) > 1 else 30
                copy_with_clear(str(vault.get(int(values[0]))["password"]), timeout)
                print(f"Password copied; clipboard clearing scheduled in {timeout} seconds")
            elif command == "generate":
                print(generate_password(int(values[0]) if values else 20))
            else:
                print("Unknown or incomplete command. Type 'help'.")
        except (VaultError, RuntimeError, ValueError) as exc:
            print(f"Error: {_terminal_text(exc)}")
        except (sqlite3.Error, OSError):
            print("Error: Vault storage operation failed. Check file permissions and integrity.")
        except (EOFError, KeyboardInterrupt):
            print("\nVault locked")
            return


def _print_audit(vault: Vault, limit: int) -> None:
    _table(("TIME", "ACTION", "CREDENTIAL"),
           ((row["occurred_at"], row["action"], row["credential_id"] or "-") for row in vault.audit_log(limit)),
           "No audit events yet.")


def _new_login_password() -> str:
    value = _secret("New login password: ")
    if value != _secret("Confirm new login password: "):
        raise VaultError("Passwords do not match")
    return value


def _print_health(vault: Vault, credential_id: int | None = None) -> None:
    rows = vault.health()
    if credential_id is not None:
        rows = [row for row in rows if row["id"] == credential_id]
        if not rows:
            raise VaultError(f"Credential {credential_id} not found")
    _table(("ID", "SERVICE", "HEALTH"),
           ((row["id"], row["service"],
             ", ".join(label for key, label in (("weak", "Weak"), ("reused", "Reused")) if row[key])
             or "No warnings") for row in rows), "No credentials to check.")


def _warn_health(vault: Vault, credential_id: int) -> None:
    try:
        row = next(row for row in vault.health() if row["id"] == credential_id)
    except (VaultError, sqlite3.Error, StopIteration):
        print("Warning: Credential saved, but the health check could not be completed.")
        return
    if row["weak"]:
        print("Warning: password may be weak")
    if row["reused"]:
        print("Warning: password is reused by another credential")


def _restore(vault: Vault, source: str) -> None:
    if input("Restore replaces the active vault. Type RESTORE to continue: ") != "RESTORE":
        print("Restore cancelled")
        return
    safety = vault.restore(source, _password(prompt="Backup master password: "))
    print(f"Backup restored. Previous vault saved to: {_terminal_text(safety)}")


def run(args: argparse.Namespace) -> None:
    if args.command == "init":
        with Vault.create(args.vault, args.admin, _password(confirm=True), args.history_limit):
            pass
        print(f"Created encrypted vault: {_terminal_text(args.vault)}")
        return
    if args.command == "generate":
        if not 1 <= args.count <= 20:
            raise VaultError("Count must be between 1 and 20")
        for _ in range(args.count):
            print(generate_password(args.length, not args.no_symbols))
        return

    prompt = "Member password: " if args.member else "Master password: "
    with Vault.open(args.vault, _password(prompt=prompt), args.member) as vault:
        if args.command == "shell":
            _shell(vault)
        elif args.command == "passwd":
            vault.change_login_password(_new_login_password())
            print("Login password changed")
        elif args.command == "add":
            vault._require_write()
            password = generate_password() if args.generate else _password(prompt="Credential password: ")
            credential_id = vault.add(args.service, args.username, password, args.website, args.private)
            print(f"Added credential {credential_id}")
            _warn_health(vault, credential_id)
            if args.generate:
                print("Generated password saved; use 'copy' to retrieve it")
        elif args.command == "list":
            _list_credentials(vault, args.query)
        elif args.command == "show":
            _show_credential(vault, args.id, args.reveal)
        elif args.command == "edit-password":
            vault._require_write()
            new = generate_password() if args.generate else _password(prompt="New credential password: ")
            vault.update_password(args.id, new)
            print("Password updated; previous password archived")
            _warn_health(vault, args.id)
        elif args.command == "delete":
            vault.delete(args.id)
            print(f"Deleted credential {args.id} and its password history")
        elif args.command == "scope":
            vault.set_scope(args.id, args.scope == "private")
            print("Credential scope updated")
        elif args.command == "audit":
            _print_audit(vault, args.limit)
        elif args.command == "health":
            _print_health(vault, args.id)
        elif args.command == "member":
            if args.member_command == "list":
                _table(("MEMBER", "ROLE"), vault.member_roles(), "No members.")
            elif args.member_command == "add":
                vault._require_admin()
                vault.add_member(args.name, _password(confirm=True, prompt="New member password: "), args.role)
                print("Member added")
            elif args.member_command == "role":
                vault.set_role(args.name, args.role)
                print("Member role updated")
            else:
                vault.remove_member(args.name)
                print("Member removed")
        elif args.command == "backup":
            print(f"Encrypted backup created: {_terminal_text(vault.backup(args.destination))}")
        elif args.command == "restore":
            _restore(vault, args.source)
        elif args.command == "history":
            for version, item in enumerate(vault.history(args.id), 1):
                password = _terminal_text(item["password"]) if args.reveal else "********"
                print(f"{version}: {password}  replaced {_terminal_text(item['replaced_at'])}")
        elif args.command == "copy":
            if args.history is None:
                value = str(vault.get(args.id)["password"])
            else:
                versions = vault.history(args.id)
                if not 1 <= args.history <= len(versions):
                    raise VaultError("History version not found")
                value = str(versions[args.history - 1]["password"])
            copy_with_clear(value, args.timeout)
            print(f"Password copied; clipboard clearing scheduled in {args.timeout} seconds")


def main() -> None:
    try:
        run(_parser().parse_args())
    except (VaultError, RuntimeError, ValueError) as exc:
        print(f"Error: {_terminal_text(exc)}", file=sys.stderr)
        raise SystemExit(1) from None
    except (sqlite3.Error, OSError):
        print("Error: Vault storage operation failed. Check file permissions and integrity.", file=sys.stderr)
        raise SystemExit(1) from None
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        raise SystemExit(1) from None

