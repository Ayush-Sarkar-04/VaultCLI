# Security

VaultCLI is a portfolio project and has not received an independent security audit. Avoid using it for critical production credentials.

## Encryption and access

- Argon2id derives a wrapping key from the master password and a random salt. The master password is never stored.
- A random vault key encrypts current and historical passwords using AES-256-GCM. Each encryption uses a fresh nonce and context-specific authenticated data.
- Password changes and history updates occur in one SQLite transaction. History retention is set when the vault is created.
- Passwords are entered through hidden prompts. Explicit reveal commands print passwords to the terminal.
- The administrator's master password and each member's password independently wrap the shared vault key using separate Argon2id salts. Each member also has a random private key wrapped with their password-derived key. Passwords are not stored.
- Private passwords and their history use the owner's private key. Other members, including administrators, cannot decrypt them with the shared key. Names, usernames, websites, owners and timestamps remain visible in the database.
- Administrators know initial member passwords. Members should change them before storing private entries. Password changes rotate the member's private key and re-encrypt their private entries and history. Old backups remain accessible with their old passwords.
- Editors can change shared entries and their own private entries. Viewers are read-only. Administrators can also manage members and restore backups. These role checks are enforced by the application and role metadata can be changed by someone with write access to the file.
- Removing a member prevents access through the updated CLI file. It cannot revoke a copied vault or shared key. Create a new vault and rotate affected credentials if access must be revoked securely. A previously shared password remains known to anyone who saw it.

## Backups and restore

Backups are SQLite copies of the vault. Passwords remain encrypted, while service names, usernames, websites, timestamps, and audit events remain readable.

Restore checks database integrity and decrypts shared passwords and the backup owner's private entries with the backup owner's master password. Other members' private entries cannot be authenticated without their passwords. Restore creates a `.before-restore` safety copy first and refuses to overwrite an existing safety copy. Keep both backups and safety copies private.

## Audit and clipboard

The local audit log records credential additions, password changes, scope changes, deletions, member and role changes, and backup and restore events. It contains action names, credential IDs when applicable, and timestamps. The CLI filters private events by owner. It does not identify the acting member. Someone with write access to the vault can alter the log.

Password health checks compare current passwords locally and use simple length, variety and common-pattern heuristics. They do not guarantee strength or check for breaches.

Clipboard clearing is best effort. The helper clears the clipboard after the requested delay only if its contents have not changed. Other local programs may read the clipboard before it clears.

## Limitations

- Python cannot guarantee immediate removal of decrypted strings or keys from memory.
- Metadata is not encrypted. Restrict access to vault files and avoid committing them to Git.
- There is no password recovery, automatic synchronization, or conflict merging.
- Role enforcement is application-level. Members who can edit the vault can change roles or shared data outside the CLI. The vault needs a trusted execution boundary for tamper-resistant permissions.
- Secure key rotation and independent security review remain future work.
