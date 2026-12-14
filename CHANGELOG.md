# Changelog

## 0.1.1

- Fix review and publication at 128 devices assigned to 100 targets. Keep the smaller per-node response limit.
- Separate signed and acknowledged sequences. Block premature exports and show outstanding removals after a failed upload.
- Migrate receipts and per-target feeds into indexed SQLite tables. Check stored signatures on startup.
- Reject weak Ed25519 keys, unsafe secret file modes and unexpected managed-file links.
- Preview pending additions, removals and empty accounts. Filter and select grants in bulk.
- Split the Rust implementation by responsibility and add migration, capacity, concurrency, browser and packaging checks.

The signed v1 format is unchanged. Review the [upgrade steps](docs/operations.md#upgrading-from-010) before replacing a running service.

## 0.1.0 · Initial release

- Single Rust executable for the SQLite relay, local signing and node reconciliation.
- English and Simplified Chinese console with per-device target assignments and last-seen receipts.
- Pinned Ed25519 manifests, explicit empty grants, stale-draft checks, version fencing and atomic local files.
- Docker Compose, Linux systemd timer templates, local OpenSSH capability report and two-server integration tests.

This version is intended for individual operators. Read SECURITY.md before enrollment. It does not automate edits to SSH configuration, terminate sessions or encrypt signing files.
