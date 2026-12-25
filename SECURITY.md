# Security

VaultCLI is a portfolio project without an independent security audit. Avoid using it for critical production credentials. Use trusted devices and restrict access to vault files and backups.

## Trust model

- Each password derives a wrapping key with Argon2id and a random salt. The master and member passwords are not stored.
- A shared vault key encrypts shared passwords and history with AES-256-GCM. Each member has a separate random private key wrapped with their password-derived key. Private passwords and history use that private key.
- Each encryption uses a fresh nonce and context-specific authenticated data. Metadata, including service names, usernames, websites, owners, timestamps and audit events, remains readable.
- Administrators know initial member passwords. Members should change them before storing private entries. Password changes rotate the private key and re-encrypt private entries and history. Old backups remain accessible with old passwords.
- Roles are enforced by the application. A member with write access to the vault can edit role metadata or shared data outside the CLI. A shared key does not provide tamper-resistant permissions.
- Removing a member blocks future CLI access to the updated file. It cannot revoke copies or keys already obtained. Previously shared passwords may already be known. For secure revocation, create a new vault and rotate affected credentials.

## Backup and restore

Backups are SQLite copies with encrypted passwords and readable metadata. Restore checks a consistent snapshot, database integrity, shared passwords and the backup owner's private entries before replacing the active vault. Other members' private entries cannot be authenticated without their passwords. A `.before-restore` safety copy is created first and is never overwritten.

Keep backups and safety copies private. A restore can bring back old member access and old passwords. Verify membership after a restore.

## Audit, health and clipboard

The local audit log records credential, scope, member, role, backup and restore changes. The CLI filters private events by owner. The log does not identify the acting member and can be altered by someone with file write access.

Health checks compare visible current passwords and use local length, variety and common-pattern heuristics. They cannot guarantee strength or detect breaches.

Clipboard clearing is best effort. The helper clears the clipboard after the delay only if its contents have not changed. Other programs may read it before clearing. Reveal commands can leave passwords in terminal scrollback.

The helper receives its comparison digest over a pipe rather than through process arguments. If helper startup fails, the CLI attempts to clear its own clipboard value immediately.

## Limitations

- Python cannot guarantee immediate removal of decrypted strings or keys from memory.
- Terminal output escapes control and formatting characters in displayed entries. Clipboard copies retain the original password.
- There is no password recovery, automatic synchronization, conflict merging or shared-key rotation.
- Manual copies can diverge. Restrict filesystem permissions and use a trusted transfer channel.
- An independent review and a trusted enforcement boundary would be needed for stronger guarantees against malicious vault editors.
