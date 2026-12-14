# Contributing

Use a clean checkout with Rust 1.86, rustfmt, Clippy, a C compiler and Python 3. Linux integration tests need OpenSSH client and server packages, a usable unprivileged login and a private home directory. Tests launch two temporary sshd processes on 127.0.0.1 with isolated host keys, no forwarding and a forced true command. No system sshd configuration is edited.

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tests/e2e.py target/release/keydock
```

For browser tests install Python Playwright in an isolated environment and install Chromium with Playwright or set CHROMIUM to the browser executable. Run `python3 tests/browser.py` from the repository root. Both desktop and narrow viewport checks use temporary keys.

Changes to the signing format, target identity, freshness policy or filesystem writes should include negative tests. Document recovery for any change affecting installed clients. Submit focused pull requests and never include real credentials or private infrastructure examples.
