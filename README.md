# KeyDock

[![CI](https://github.com/XuCpeng/keydock/actions/workflows/ci.yml/badge.svg)](https://github.com/XuCpeng/keydock/actions/workflows/ci.yml) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

**Manage SSH public keys in one place. Keep signing authority off the web server.**

[中文指南](docs/zh-CN.md) · [Operations](docs/operations.md) · [Trust model](SECURITY.md) · [Releases](https://github.com/XuCpeng/keydock/releases)

KeyDock is a small self-hosted SSH access manager for an individual operator with several devices and Linux accounts. A phone or laptop keeps its own Ed25519 private key. Add the public half once, choose the accounts it can reach, and approve the exact changes from a trusted computer. Your SSH client still connects directly to OpenSSH.

![KeyDock console with a device grant awaiting approval](docs/console.png)

## How a change travels

1. The bilingual web console saves a **draft** in SQLite. An administrator token alone cannot sign it.
2. The local CLI computes a per-account diff against the local archive for the relay’s current sequence. Check the device fingerprints through a separate channel. A SHA-256 confirmation binds your decision to the draft, local sequence and relay sequence.
3. The CLI signs a separate Ed25519 snapshot for each target. The server stores and distributes these snapshots. A node receives only its own feed.
4. A short-lived sync process checks the pinned key, target, sequence, time window and existing file. It atomically replaces one dedicated file and reports the applied digest. OpenSSH reads local files even if the relay goes down.

A **target** is one fixed host ID and Linux login. Use unique IDs across your installation. Existing target bindings cannot be renamed or dropped after signing. Remove all their grants to retire them.

## Quick start

Download a matching binary from [Releases](https://github.com/XuCpeng/keydock/releases) and check SHA256SUMS, or use Rust 1.89+ with a C compiler.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
keydock init ./owner http://127.0.0.1:8787
keydock serve ./owner/trust.json ./relay.db
```

Open <http://127.0.0.1:8787> and paste the contents of **owner/admin.token**. The CLI creates a new private directory and refuses to overwrite one. Never upload owner.json. This local setup is for evaluation. For remote targets, initialize a separate owner on a trusted machine using the final HTTPS origin and copy **only trust.json** to the relay. See [deployment](docs/operations.md).

In the console add an account such as ID **web-01**, login **deploy**. Add a device, paste its single-line OpenSSH public key and tick web-01. From the original directory on the signer:

```sh
keydock review ./owner
# Verify every fingerprint and account. Substitute the complete printed review hash.
keydock publish ./owner REVIEW_SHA256
keydock export ./owner web-01 ./node-web-01.json
```

To see the result locally without changing SSH settings:

```sh
mkdir -m 755 managed
keydock sync ./node-web-01.json ./managed/deploy --bootstrap
ssh-keygen -lf ./managed/deploy
keydock sync ./node-web-01.json ./managed/deploy
```

Refresh the console to see the receipt. For a real machine, transfer the node file privately and follow the [OpenSSH integration and recovery procedure](docs/operations.md). KeyDock never edits sshd_config automatically.

## Recovering an interrupted publish

Run `keydock status ./owner` to compare signer and relay sequences. Use `keydock retry ./owner` to resend the same signed release. If the draft changed, review it again. Export a binding only after delivery succeeds. See [upgrade and recovery](docs/operations.md#upgrading-from-010).

## Revoking a device

Remove the device or edit its grants. Review and publish again. If **any** target is empty, verify recovery access and add `--allow-clear`. Wait for each affected target's current receipt and check a fresh SSH connection without multiplexing. An offline node retains the last keys it installed. Existing sessions and keys in other authorization sources remain valid.

## Scope of v0.1

- One operator, up to 100 account targets and 128 Ed25519 keys. Device names, login names and target IDs are ASCII identifiers, 1–48 characters. Names start with an alphanumeric character and may also contain dots, underscores and hyphens.
- Linux and macOS CLI. Linux systemd timers. Windows and mobile clients can submit public keys through a browser. No VPN or SSH proxy required.
- No managed SSH certificates, arbitrary key options, automatic proof of possession, hardware-backed signing or post-quantum authentication. [The included probe](tools/ssh-capabilities.sh) checks local OpenSSH algorithm support only.
- No password reset service. Back up the private signing directory separately. Read [the security limitations](SECURITY.md) before relying on it.

[Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
