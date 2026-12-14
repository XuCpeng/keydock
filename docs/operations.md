# Operator guide · v0.1

## Roles and files

Use one trusted signer, one relay and one binding per managed OS account. All binaries are the same CLI. The signer needs no inbound ports. The sync job opens an outbound HTTPS connection. There is no SSH connection from the relay to the node.

| Where | File | Contents |
|---|---|---|
| Trusted signer only | owner/owner.json | Signing seed, publisher secret, node credentials, last signed policy and counter |
| Operator | owner/admin.token | Console bearer token. Treat it as a password |
| Relay | trust.json | Public verification key, random instance ID and SHA-256 token verifiers |
| Relay | keydock.db | Current draft, latest releases, receipts and 60 recent events |
| Each node | /etc/keydock/nodes/LOGIN.json | Pinned root and minimum release, URL, binding and one client secret |
| Each node | /etc/keydock/authorized_keys/LOGIN | Signed envelope in comment lines plus rendered public keys |

All paths in the following examples assume a trusted working directory. Never put the signer directory on the relay, in a shared volume, in a Git checkout or in a Docker build context.

## Start a relay

On the trusted computer, replace the example origin. Only HTTPS origins and loopback HTTP are accepted. No path prefix, query string or redirect.

```sh
umask 077
keydock init "$HOME/keydock-owner" https://keys.example.org
scp "$HOME/keydock-owner/trust.json" operator@relay:trust.json
```

On the relay, from a clean checkout, copy that trust file beside compose.yaml. The non-root container must be able to read this **public verification file**. No plaintext credentials are in it.

```sh
install -m 644 "$HOME/trust.json" ./trust.json
docker compose up -d --build
curl -fsS http://127.0.0.1:8787/healthz
```

The bundled Compose file binds only to host loopback. Use a dedicated DNS name. For a Caddy instance on the host:

```caddy
keys.example.org {
    reverse_proxy 127.0.0.1:8787
}
```

Allow at least 4 MiB for the publication endpoint. Apply reasonable connection limits, redact Authorization headers and do not log request bodies. Limit administrative routes to a private network if possible. Test HTTPS and ensure GET /v1/state without credentials returns 401. The root page and health endpoint are public. The browser keeps the token in memory until the page reloads. Lock the page when finished.

## Publish and enroll

Follow the [quick start](../README.md) using your real owner path. A target ID represents a fixed machine/account pair, e.g. web-01-deploy. Confirm its Linux username independently. The console accepts a standard single-line .pub file with an optional comment. It discards comments. Manually check the review fingerprints against `ssh-keygen -lf device.pub` on the originating devices. Select only intended targets. A stale review hash aborts.

Before enrolling a node:

- Confirm a second independent recovery login and console access. Keep that session open.
- Check the effective SSH configuration for this account, including Match blocks, external key providers and certificate authorities. Resolve any conflicts before proceeding.
- Export a fresh bootstrap file after publishing. Transfer it **directly** over an authenticated channel with the host key verified. Do not download trust roots from the relay. Never clone the same node file across machines.
- Confirm at least one unrelated working recovery key. Do not add the same managed key to the recovery file. Never use the recovery file as sync output.

Example on a Debian 12 target for user deploy. Adjust the binary and node filenames. Use a root-controlled staging directory. Review scripts and verify checksums first.

```sh
sudo install -m 755 keydock /usr/local/bin/keydock
sudo install -d -o root -g root -m 755 /etc/keydock /etc/keydock/authorized_keys
sudo install -d -o root -g root -m 700 /etc/keydock/nodes
sudo install -o root -g root -m 600 node-web-01.json /etc/keydock/nodes/deploy.json
sudo /usr/local/bin/keydock sync /etc/keydock/nodes/deploy.json /etc/keydock/authorized_keys/deploy --bootstrap
sudo ssh-keygen -lf /etc/keydock/authorized_keys/deploy
```

The final filename must exactly equal the login. Bootstrap refuses an existing file. Later syncs refuse a missing or changed file. If a receipt failed after a write, rerun without --bootstrap. Retain this directory under root ownership with no group/other write access. The systemd unit runs as root to satisfy [OpenSSH file ownership checks](https://man.openbsd.org/sshd_config#StrictModes) and restricts filesystem writes to the managed directory. The synchronizer is trusted code on the host.

Back up the original sshd configuration. Preserve **all existing effective paths** and append the extra file to the effective [AuthorizedKeysFile](https://man.openbsd.org/sshd_config#AuthorizedKeysFile) setting. The following example assumes the only existing paths are the two shown first. Adapt to your machine. Do not blindly append a duplicate directive.

```text
AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2 /etc/keydock/authorized_keys/%u
```

Run `sudo sshd -t` and inspect `sudo sshd -T -C user=deploy,host=client.example,addr=192.0.2.1` using your real client details. Only after validating the effective paths, reload the SSH service (Debian: `sudo systemctl reload ssh`). From a separate connection test both new and rescue keys with connection sharing and password fallback disabled. Restore the prior configuration if either fails. Later file changes require no SSH reload.

```sh
sudo install -m 644 deploy/keydock-sync@.service deploy/keydock-sync@.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start keydock-sync@deploy.service
sudo systemctl enable --now keydock-sync@deploy.timer
sudo journalctl -u keydock-sync@deploy.service -n 10
```

The timer starts after boot and runs about every five minutes with jitter. No automatic SSH configuration changes, remote commands or software updates are accepted from the relay.

## Operations and recovery

- **Network failure.** The current file remains usable. Sync again when reachable. If the latest release was signed more than seven days ago and has never been installed, review and sign a newer release. Refresh the dashboard manually. A stale or absent receipt is not evidence of revocation.
- **Failed upload.** The CLI saves the signed release before sending it. Use `keydock retry OWNER`. A conflicting draft requires a fresh review. The server accepts increasing sequence numbers, including gaps. Use only one active signer.
- **Emergency removal.** Reach offline targets through a trusted recovery channel. Disable their timers and remove the managed path from the effective SSH configuration after verifying recovery access. Check other login sources and existing sessions. Restore managed access only after fetching and verifying the current policy.
- **Backups.** Keep encrypted offline copies of the whole signing directory after every publish. Use SQLite's online backup API or stop the service and copy the entire data directory including WAL files, plus trust.json. Never replace newer signer state with an old counter. Test restores with an isolated copy and compare local release numbers and bindings.
- **Upgrade.** Keep the database, trust file and signing directory. Back up, replace the binary or rebuild the image, restart, then check health, authenticated state, policy versions and a real node receipt. To roll back use the prior binary and compatible DB. Never roll back a managed file to undo a release. Sign a higher sequence.
- **Reinstall.** If a node loses its managed file, investigate why. Obtain the latest export from the trusted signer first. Do not reuse an old bootstrap file. The sequence fence lives on disk, so a complete disk rollback requires independent recovery.
- **Uninstall.** Verify emergency access first, disable the timer and restore the prior effective SSH configuration. Test new sessions after reload. Only then remove dedicated files and credentials. Stopping the web server alone does not revoke access.

## Upgrading from 0.1.0

1. Pause edits and publishes. Compare the signer and relay sequences with `keydock status OWNER`. Resolve pending delivery first. Back up the complete owner directory, trust file and SQLite database as described above.
2. Check that owner.json, release archives and node credentials are private regular files owned by the invoking user (mode 0600). The signer and managed output directories must belong to that user and deny group and other writes. Use root ownership for the supplied service template.
3. Restart a single relay with the existing trust file and database. Startup validates keys and signed releases, builds the feed index and imports inline receipts in one transaction. If validation fails, retain the original backup and inspect the old state using an isolated copy. Do not initialize a replacement owner.
4. Upgrade the signer, rerun status and regenerate any pending review digest. Legacy owner files need a reachable relay on export until the next successful retry or publish. Update nodes without repeating bootstrap. Verify a new receipt and test recovery access.

The signed v1 bytes and installed files remain compatible. Never run mixed relay versions against one database. If preflight fails before new writes, restore the matching database backup and prior relay. After any new publish, preserve the highest counter and recover forward.
