# VaultCLI

VaultCLI is a Python command-line password manager. It stores credentials locally in a SQLite vault, encrypts passwords, and keeps a configurable history when a password changes.

Version 0.7.0 adds admin, editor and viewer roles, plus private and shared credentials. Each member uses an individual password.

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
| Add a private entry | `vault --vault family.vault add Personal ayush@example.com --private` |
| Move an entry | `vault --vault family.vault scope 1 private` |

Health checks flag short passwords, low character variety, a small set of common patterns, and reuse across current credentials. They also warn after adding or changing a password. These local heuristics cannot guarantee strength and do not check breach databases.

## Member logins

```powershell
vault --vault family.vault member add alice --role editor
vault --vault family.vault member add bob --role viewer
vault --vault family.vault member list
vault --vault family.vault --member alice shell
vault --vault family.vault --member alice passwd
vault --vault family.vault member role bob editor
vault --vault family.vault member remove alice
```

An administrator sets each member's initial password when adding them. Each member should run `passwd` with `--member NAME` to set a password only they know before adding private entries. This also rotates their private key. Previously copied vaults retain their old contents.

Editors can create, change and delete shared entries and their own private entries. Viewers can read shared entries and their own private entries. Administrators can also manage members, change roles and restore backups. Other members' private entries are unavailable through the CLI, including to administrators.

Entries are shared by default. Use `--private` when adding a personal entry. Use `scope ID shared` to share your private entry, including its history, or `scope ID private` to make a shared entry private to you. Making a previously shared entry private cannot erase copies others already have.

Existing v0.3.0 and v0.5.0 vaults upgrade on successful unlock. Existing entries remain shared and existing members become editors. Back up the vault file securely before upgrading. Older versions cannot open the upgraded format.

Members with private entries must remove or share those entries before an administrator can remove their account. A viewer must be promoted temporarily to change their entries. Roles are enforced by the application and are not tamper-resistant against someone with write access to the vault file. See [SECURITY.md](SECURITY.md).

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

Restore requires an administrator and the backup's owner master password. It checks database integrity and validates shared passwords and the owner's private entries before saving the previous vault as `family.vault.before-restore`. Other members' private entries require their own passwords to verify. An existing safety copy prevents another restore until you move it to a secure location. Backups retain encrypted passwords and readable metadata.

## Testing

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the test suite on pushes and pull requests.

## Project status

Implemented features include password encryption, credential management, password history, generation, clipboard copying, an interactive shell, audit logging, backup and restore, health checks, member logins, roles, and private and shared entries.

Planned work includes security hardening, integration tests and release polish. The current vault has no synchronization or merge support. See [SECURITY.md](SECURITY.md) for limitations before using it.
