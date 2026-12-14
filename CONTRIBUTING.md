# Contributing to KeyDock

Start with a concrete use case or a reproduction using temporary keys. For sensitive issues use the [private reporting form](https://github.com/XuCpeng/keydock/security/advisories/new). Keep credentials, personal hostnames, real public keys and production logs out of issues and pull requests.

## Repository map

| Area | Responsibility |
| --- | --- |
| `src/public_key.rs`, `src/protocol/` | OpenSSH parsing, wire types, policy checks, signed manifests and reconciliation |
| `src/cli.rs`, `src/signer.rs` | CLI dispatch, local review, release archive, signing and export |
| `src/server/` | HTTP authorization, relay handlers, SQLite transactions and schema |
| `src/sync.rs`, `src/files.rs`, `src/http.rs` | Node sync, durable writes and bounded HTTP requests |
| `web/` | Embedded English and Chinese UI. No runtime asset service or frontend build |
| `tests/` | Rust protocol tests and isolated Python integration suites |
| `deploy/`, `tools/` | systemd templates, OpenSSH capability probe and release tooling |

Keep signature checks independent of HTTP and SQLite. The relay stores a draft and a signed snapshot. Its per-target feeds are derived from that snapshot in the same transaction. Receipts describe one target and must never rewrite the snapshot. The signer stores its counter before delivery and tracks acknowledged delivery separately. See [the trust model](SECURITY.md) before changing these boundaries.

## Development checks

Use Rust 1.89 with rustfmt and Clippy, a C compiler, Python 3.11+, Node.js with npm, and OpenSSH. Run from the project root. Use a virtual environment for Python tools.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ruff==0.14.10 playwright==1.60.0
ruff format --check tests tools
ruff check tests tools
npx --yes prettier@3.6.2 --check web
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
python tests/upgrade.py target/release/keydock
python tests/capacity.py target/release/keydock
python -m playwright install chromium
python tests/browser.py
```

Set `CHROMIUM` to an existing browser executable to skip the browser download. Set `SCREENSHOTS` to an existing directory for desktop and phone captures. Pass a verified 0.1.0 binary as a second argument to `tests/upgrade.py` to generate legacy state with the old executable. By default the test constructs that layout locally. A simulated upload failure is expected.

On Linux run `python tests/e2e.py target/release/keydock` as an unprivileged user with a private home directory, openssh-server installed and /run/sshd available. The suite starts two isolated loopback daemons with temporary keys, a forced true command and forwarding disabled. It leaves the host SSH configuration alone.

Use small focused commits. Include negative cases for signing, binding, freshness and filesystem changes. Update both languages for UI changes and document recovery for changes affecting deployed clients.

## Packaging a release

Update Cargo.toml, Cargo.lock and CHANGELOG.md together. Verify CI and build both binaries from the same commit on their respective platforms. Check each binary with `keydock --version` before packaging. From a clean checkout with both files available, run the following with a new output directory.

```sh
cargo vendor --locked vendor > /dev/null
python3 tools/package.py --vendor vendor --out dist \
  --linux-x86-64 /path/to/linux/keydock --macos-arm64 /path/to/macos/keydock
(cd dist && shasum -a 256 -c SHA256SUMS)
```

Inspect both archives and run the unpacked binaries. The script includes an explicit list of documentation and service files, dependency notices, and a CycloneDX inventory of Cargo.lock across targets. Check native runtime dependencies separately. Checksums detect corruption. Their authenticity depends on the release channel.
