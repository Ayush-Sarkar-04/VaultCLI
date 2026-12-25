# VaultCLI

VaultCLI is a Python command-line password manager. It stores credentials locally in a SQLite vault, encrypts passwords, and keeps a configurable history when a password changes.

Version 0.5.0 adds password health checks and individual member logins. Members currently share access to all credentials. Private areas and fine-grained roles are planned.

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

The CLI prompts for passwords without displaying them. Commands without `--member` unlock as the administrator.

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
| Check password health | `vault --vault family.vault health` |
| Check one entry | `vault --vault family.vault health 1` |

Health checks flag short passwords, low character variety, a small set of common patterns, and reuse across current credentials. They also warn after adding or changing a password. These local heuristics cannot guarantee strength and do not check breach databases.

## Member logins

```powershell
vault --vault family.vault member add alice
vault --vault family.vault member list
vault --vault family.vault --member alice shell
vault --vault family.vault member remove alice
```

The administrator sets each member's password when adding them. Existing v0.3.0 vaults can be opened with the original master password; the member table is created on unlock. Back up the vault before upgrading.

All members can read and change all credentials. The CLI reserves member management and restore for the administrator. Each member unlocks the same vault key, so these restrictions are application-level and do not protect against a member modifying the database or application. Removing a member cannot revoke copies of a vault or key already obtained. Use trusted devices and members.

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

Implemented features include password encryption, credential management, password history, generation, clipboard copying, an interactive shell, audit logging, backup and restore, health checks, and member logins.

Planned work includes private and shared credentials and finer role permissions. The current vault has no synchronization or merge support. See [SECURITY.md](SECURITY.md) for limitations before using it.
