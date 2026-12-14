# Security model

KeyDock 0.1 is early software for single-operator deployments. It has not received an independent security audit. Keep a tested recovery path. Do not rely on it for immediate revocation or to contain a compromised root account.

## Trust boundaries

- The operator's local signing directory is the authority. Files are **not encrypted by the application**. Use disk encryption, local access controls and encrypted offline backups. Never paste a signing key or SSH private key into the console.
- The browser edits drafts. Treat the relay and every draft as untrusted. Compare the exact CLI diff and key fingerprints with the original devices. Do not execute instructions supplied by a compromised UI. Manual registration does not prove possession.
- A relay compromise can expose inventory, change drafts, suppress updates, replay unexpired signed updates not seen by a node, forge reports or cause downtime. It cannot independently sign a new grant under a separately pinned key. TLS is still required.
- Target IDs are labels pinned during installation, not hardware identity. Root on the target, image cloning, duplicate grants in another source, user-writable authorized_keys and already-open SSH sessions are outside this guarantee. Do not share a binding between nodes.
- Management credentials are high-entropy bearer tokens, not MFA. No automatic rotation or multi-user role management. For suspected signing-key compromise, isolate affected nodes, review logins and re-enroll from an independently verified new root. A replacement instance with new credentials and fresh bindings is the supported full reset. Do not blindly reuse old grants.

## Protocol v1

The signer signs the exact UTF-8 JSON payload bytes prefixed by ASCII `keydock/manifest/v1` and one zero byte using Ed25519. The envelope carries standard padded Base64 payload and signature. The digest used by node pins and receipts is the lowercase hex SHA-256 of the Base64 payload string. Each manifest binds instance, target ID, login, version, positive sequence, issue and apply times, explicit clear and sorted canonical keys. The verifier checks the strict signature before decoding the manifest, rejects unknown fields and rebuilds the entire file including the signed comment block. Only unadorned Ed25519 keys are allowed.

A new write permits 300 seconds of future clock skew and a seven-day first-apply window. That window does not expire previously installed grants. The existing authenticated file doubles as a high-water mark. Equal releases are idempotent, conflicting or lower releases fail. The node writes a private temporary file, sets its final public-key permissions, syncs, atomically installs, syncs the parent and checks the result before reporting. A receipt describes the file, not a successful login. The relay's recent activity list is not an immutable audit log.

## Local state and delivery

Protect the complete signing directory, including release archives. Review uses the archived policy matching the sequence reported by the relay. A sequence below the last recorded acknowledgement blocks review. Acknowledgement only confirms a successful HTTP response. Verify the actual target separately. A compromised relay can lie about delivery.

Secret files must belong to the invoking user and grant no permissions to group or others. Keep all parent directories under trusted control. Use separate paths for bootstrap credentials, managed files and emergency access.

## Reporting

Use the repository's [private vulnerability report](https://github.com/XuCpeng/keydock/security/advisories/new) form for sensitive reports. Do not include tokens, signing material, infrastructure details or private logs in public issues.
