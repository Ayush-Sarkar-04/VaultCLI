# Security design and limitations

- Master passwords are processed with Argon2id and are never stored.
- A random vault key encrypts passwords with AES-256-GCM authenticated encryption.
- Every encrypted value receives a fresh 96-bit nonce and context-specific authenticated data.
- Password replacement and history insertion occur in one SQLite transaction.
- Passwords are requested with `getpass` and are not accepted as CLI arguments.
- Clipboard clearing is attempted by a detached helper and only clears the clipboard if its content is unchanged.

## Known limitations

- Python cannot guarantee immediate removal of decrypted strings from memory.
- Clipboard contents may be observed by other local processes before clearing.
- Clipboard clearing is best-effort and may fail if the helper process or clipboard provider stops.
- Vault metadata such as service names, usernames, websites, and timestamps is not encrypted in this milestone.
- The application has not received an independent security audit.
- Backups retain encrypted passwords and readable vault metadata. Restore preserves a safety copy of the previous vault.
- Audit logs are local and can be modified by someone with file access. They are not tamper evident.
- Multi-user keys, sharing, permissions, and master password recovery are not implemented yet.

Do not use this milestone for critical production credentials.
