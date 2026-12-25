# VaultCLI

VaultCLI is a portable Python password manager for families and small teams. It stores encrypted passwords and their history in a local SQLite file, with individual member logins, private entries and shared entries.

**Portfolio software.** VaultCLI has not undergone an independent security audit. Read [SECURITY.md](SECURITY.md) before use and avoid critical production credentials.

## Install

Requires Python 3.10 or newer. On Windows, run the following from the project directory.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

On macOS or Linux, use `python3 -m venv .venv` and `source .venv/bin/activate`, then install with `python -m pip install -e .`.

## Quick start

```powershell
vault --vault family.vault init --admin ayush --history-limit 10
vault --vault family.vault add Instagram ayush@example.com
vault --vault family.vault list
vault --vault family.vault show 1
```

Enter passwords at the hidden prompts. Commands without `--member` unlock as the vault owner. Use dummy credentials while evaluating the project.

## Members and sharing

```powershell
vault --vault family.vault member add alice --role editor
vault --vault family.vault member add bob --role viewer
vault --vault family.vault member list
vault --vault family.vault --member alice passwd
vault --vault family.vault --member alice add Personal alice@example.com --private
vault --vault family.vault --member alice list
```

The administrator sets an initial password for each member. Members should change it with `passwd` before saving private entries. A password change rotates that member's private key and re-encrypts their private entries and history.

| Role | Shared entries | Own private entries | Member management and restore |
| --- | --- | --- | --- |
| Admin | Read and write | Read and write | Yes |
| Editor | Read and write | Read and write | No |
| Viewer | Read | Read | No |

Private entries are unavailable to other members through the CLI, including administrators. Entries are shared by default. Roles can be changed with `member role NAME ROLE`. A member must remove or share their private entries before an administrator can remove the account. A viewer needs temporary editor access to make those changes.

Move an entry and its history with `scope ID private` or `scope ID shared`. Making an entry private cannot erase copies previously seen by other members.

## Daily commands

| Task | Example |
| --- | --- |
| Generate passwords | `vault generate --length 24 --count 3` |
| Add with a generated password | `vault --vault family.vault add GitHub ayush@example.com --generate` |
| Find an entry | `vault --vault family.vault show Instagram` |
| Reveal a password | `vault --vault family.vault show 1 --reveal` |
| Change a credential password | `vault --vault family.vault edit-password 1` |
| View masked history | `vault --vault family.vault history 1` |
| Reveal history | `vault --vault family.vault history 1 --reveal` |
| Copy to clipboard | `vault --vault family.vault copy 1 --timeout 30` |
| Check strength and reuse | `vault --vault family.vault health` |
| Delete an entry and history | `vault --vault family.vault delete 1` |

A service name must identify exactly one visible entry. Use a numeric ID when names are ambiguous. Health checks use local heuristics and compare visible current passwords. They do not check breach databases.

## Interactive shell

Unlock once with `vault --vault family.vault shell` or `vault --vault family.vault --member alice shell`. Type commands at the `vault>` prompt.

```text
list
show Instagram
edit 1
history 1
health
lock
```

Type `help` for shell commands. Revealed passwords can remain in terminal scrollback. Clipboard clearing is best effort.

Credential lists, health reports, member lists and audit logs use aligned plain-text tables. For example

```text
ID  SERVICE  USERNAME          WEBSITE  UPDATED                    SCOPE
--  -------  ----------------  -------  -------------------------  -------
1   GitHub   ayush@example.com -        2026-12-25T19:50:11+00:00  Shared
```

The output works in standard terminals without additional UI dependencies.
Long table values are shortened for display. Use `show ID` for the full entry.
Control characters are escaped in displayed values. Clipboard copies retain the original password.

## Backup, restore and migration

```powershell
vault --vault family.vault audit --limit 20
vault --vault family.vault backup family-backup.vault
vault --vault family.vault restore family-backup.vault
```

Restore requires an admin and the backup owner's master password. It validates a snapshot before replacing the active vault and saves the old vault as `family.vault.before-restore`. Move an existing safety copy to a secure location before restoring again. Other members' private passwords cannot be verified without their passwords.

Vaults from v0.3 through v1.0.0 upgrade on successful unlock. Legacy entries remain shared and legacy v0.5 members become editors. Securely copy the original vault before upgrading. Older versions cannot open the upgraded format.

New credential IDs increase monotonically within the current vault. Restoring an older backup also restores its ID counter.

For multiple devices, transfer the vault file manually using a trusted channel. Keep one authoritative copy and avoid concurrent edits. VaultCLI does not sync or merge files.

## Development and testing

```powershell
python -m unittest discover -s tests -v
```

The suite covers CLI flows, permissions, private keys, migration, backup and restore, password history and corruption handling. GitHub Actions runs it on Windows and Linux with Python 3.10 and 3.12.

## Release scope

Version 1.0.1 fixes concurrent credential updates, clipboard helper exposure, ID reuse and history-limit validation. The offline CLI includes password history, generation, health checks, clipboard copying, audit logs, backup and restore, member roles, and private and shared entries. Security limitations and the trust model are in [SECURITY.md](SECURITY.md).
