# Changelog

## 0.1.0 · Initial release

- Single Rust executable for the SQLite relay, local signing and node reconciliation.
- English and Simplified Chinese console with per-device target assignments and last-seen receipts.
- Pinned Ed25519 manifests, explicit empty grants, stale-draft checks, version fencing and atomic local files.
- Docker Compose, Linux systemd timer templates, local OpenSSH capability report and two-server integration tests.

This version is intended for individual operators. Read SECURITY.md before enrollment. It does not automate edits to SSH configuration, terminate sessions or encrypt signing files.
