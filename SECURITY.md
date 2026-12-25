# Security

VaultCLI is a portfolio project and has not received an independent security audit. Avoid using it for critical production credentials.

## Encryption and access

- Argon2id derives a wrapping key from the master password and a random salt. The master password is never stored.
- A random vault key encrypts current and historical passwords using AES-256-GCM. Each encryption uses a fresh nonce and context-specific authenticated data.
- Password changes and history updates occur in one SQLite transaction. History retention is set when the vault is created.
- Passwords are entered through hidden prompts. Explicit reveal commands print passwords to the terminal.
- The administrator's master password and each member's password independently wrap the same vault key using separate Argon2id salts. Passwords are not stored.
- All members can read and change all credentials. Member management and restore are restricted to the administrator in the application. These checks cannot stop a member who has the vault key from modifying a copy of the database or application.
- Removing a member prevents future logins to the updated file through the CLI. It cannot revoke an already copied vault or key. Rotate the vault and affected credentials if access must be revoked securely.

## Backups and restore

Backups are SQLite copies of the vault. Passwords remain encrypted, while service names, usernames, websites, timestamps, and audit events remain readable.

Restore checks database integrity and decrypts the stored passwords with the backup's master password before copying the backup into the active vault. It creates a `.before-restore` safety copy first and refuses to overwrite an existing safety copy. Keep both backups and safety copies private.

## Audit and clipboard

The local audit log records credential additions, password changes, deletions, member additions and removals, and backup and restore events. It contains action names, credential IDs when applicable, and timestamps. It does not identify the acting member. Someone with write access to the vault can alter the log.

Password health checks compare current passwords locally and use simple length, variety and common-pattern heuristics. They do not guarantee strength or check for breaches.

Clipboard clearing is best effort. The helper clears the clipboard after the requested delay only if its contents have not changed. Other local programs may read the clipboard before it clears.

## Limitations

- Python cannot guarantee immediate removal of decrypted strings or keys from memory.
- Metadata is not encrypted. Restrict access to vault files and avoid committing them to Git.
- There is no password recovery, automatic synchronization, or conflict merging.
- Private and shared areas, fine-grained roles, and secure key rotation are planned.
