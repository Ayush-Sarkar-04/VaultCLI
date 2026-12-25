# Changelog

## 1.0.3

- Share credential display between the shell and CLI.
- Escape terminal control characters and limit table column widths.
- Validate shell arguments before running commands.

## 1.0.2

- Align credential, health, member and audit tables.
- Group shell help by task and show helpful empty states.

## 1.0.1

- Lock writes before checking credential scope and permissions.
- Keep clipboard comparison digests out of process arguments.
- Reserve credential IDs across deletions and validate history limits.
- Add regression tests and upgrade the vault format on unlock.

## 1.0.0

- Complete the offline CLI feature scope with member roles and private/shared credentials.
- Validate restore snapshots before replacement and retain a safety copy.
- Harden vault creation, hidden password prompts and storage error handling.
- Add CLI integration, migration rollback and failed-restore tests.
- Run tests on Windows and Linux with Python 3.10 and 3.12.
- Document migration, manual transfer and security limitations.

Existing vaults upgrade on successful unlock. Back up the original file first. Older versions cannot open the upgraded format.
