# Security

VaultCLI is a portfolio project and has not received an independent security audit. Avoid using it for critical production credentials.

## Encryption and access

- Argon2id derives a wrapping key from the master password and a random salt. The master password is never stored.
- A random vault key encrypts current and historical passwords using AES-256-GCM. Each encryption uses a fresh nonce and context-specific authenticated data.
- Password changes and history updates occur in one SQLite transaction. History retention is set when the vault is created.
- Passwords are entered through hidden prompts. Explicit reveal commands print passwords to the terminal.
- One master password unlocks the vault. The admin label does not enforce permissions or provide separate member accounts.

## Backups and restore

Backups are SQLite copies of the vault. Passwords remain encrypted, while service names, usernames, websites, timestamps, and audit events remain readable.

Restore checks database integrity and decrypts the stored passwords with the backup's master password before copying the backup into the active vault. It creates a `.before-restore` safety copy first and refuses to overwrite an existing safety copy. Keep both backups and safety copies private.

## Audit and clipboard

The local audit log records credential additions, password changes, deletions, and backup and restore events from this release onward. It contains action names, credential IDs when applicable, and timestamps. Someone with write access to the vault can alter the log.

Clipboard clearing is best effort. The helper clears the clipboard after the requested delay only if its contents have not changed. Other local programs may read the clipboard before it clears.

## Limitations

- Python cannot guarantee immediate removal of decrypted strings or keys from memory.
- Metadata is not encrypted. Restrict access to vault files and avoid committing them to Git.
- There is no password recovery, automatic synchronization, or conflict merging.
- Separate member keys, private and shared areas, and role permissions are planned.
