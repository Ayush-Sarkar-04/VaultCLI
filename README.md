# VaultCLI

VaultCLI is a Python command-line password manager. It stores credentials locally in a SQLite vault, encrypts passwords, and keeps a configurable history when a password changes.

The current release supports one master password per vault. Family and team accounts, private and shared areas, and member roles are planned.

## Installation

Requires Python 3.10 or newer.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

On macOS or Linux, activate the environment with `source .venv/bin/activate`.

## Getting started

```powershell
vault --vault family.vault init --admin ayush
vault --vault family.vault add Instagram ayush@example.com
vault --vault family.vault list
vault --vault family.vault show 1
```

The CLI prompts for passwords without displaying them. The admin name is a label in this release and does not create a separate login.

## Commands

| Task | Example |
| --- | --- |
| Generate passwords | `vault generate --length 24 --count 3` |
| Generate a password while adding | `vault --vault family.vault add GitHub ayush@example.com --generate` |
| Find an entry | `vault --vault family.vault show Instagram` |
| Reveal a password | `vault --vault family.vault show 1 --reveal` |
| Change a password | `vault --vault family.vault edit-password 1` |
| View history | `vault --vault family.vault history 1` |
| Copy a password | `vault --vault family.vault copy 1 --timeout 30` |
| Delete an entry and its history | `vault --vault family.vault delete 1` |

Set the history limit when creating a vault with `init --admin ayush --history-limit 10`. Use `history 1 --reveal` to display old passwords. A service name must identify exactly one entry.

## Interactive shell

Unlock once for several commands:

```text
vault --vault family.vault shell
vault> list
vault> show Instagram
vault> edit 1
vault> history 1
vault> lock
```

Type only the command after the `vault>` prompt. Type `help` for available commands.

## Audit and backup

```powershell
vault --vault family.vault audit --limit 20
vault --vault family.vault backup family-backup.vault
vault --vault family.vault restore family-backup.vault
```

Restore requires confirmation and the backup's master password. It validates the backup and saves the previous vault as `family.vault.before-restore`. An existing safety copy prevents another restore until you move it to a secure location. Backups retain encrypted passwords and readable metadata.

## Testing

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the test suite on pushes and pull requests.

## Project status

Implemented features include password encryption, credential management, password history, generation, clipboard copying, an interactive shell, audit logging, and backup and restore.

Planned work includes member accounts, private and shared credentials, roles, and password strength and reuse checks. The current vault has no synchronization or merge support. See [SECURITY.md](SECURITY.md) for limitations before using it.
