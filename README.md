# VaultCLI

A portable command-line password vault with authenticated encryption and automatic password history.

This first milestone supports one administrator and private credentials. Multi-member sharing and roles are deliberately deferred until the encryption and history foundation is proven.

## Install

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e .
```

## Use

```bash
vault --vault family.vault init --admin ayush
vault --vault family.vault add Instagram ayush@example.com
vault --vault family.vault list
vault --vault family.vault edit-password 1
vault --vault family.vault history 1
vault --vault family.vault copy 1 --timeout 30
vault generate --length 24 --count 3
```

For normal use, unlock once and run several commands:

```text
vault --vault family.vault shell
vault> list
vault> show 1
vault> edit 1
vault> history 1
vault> copy 1 30
vault> lock
```

Passwords are requested interactively and should never be supplied as command arguments.

## Audit and backups

```bash
vault --vault family.vault audit --limit 20
vault --vault family.vault backup family-backup.vault
vault --vault family.vault restore family-backup.vault
```

Restore asks for confirmation and the backup's master password. It validates the backup and saves the previous vault as `family.vault.before-restore`. Move that safety copy to a secure location before another restore. Backups retain the vault's encrypted passwords and readable metadata. Audit entries record credential changes and backup operations from this version onward.

## Test

```bash
python -m unittest discover -s tests -v
```

## Current boundary

The vault is local and has no synchronization or merge support. Treat one file as authoritative. This project has not received an independent security audit and should not yet protect critical real-world credentials.

