//! Apply one signed feed to a dedicated OpenSSH file, then acknowledge disk state.
use crate::{
    files::{atomic, checked_dir, lock, parent, read_secret},
    http::{client, decode, success},
};
use anyhow::{Context, Result, bail, ensure};
use keydock::protocol::{Envelope, MAX, Node, Receipt, now, reconcile, valid};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

pub(crate) fn sync(config: &Path, path: &Path, bootstrap: bool) -> Result<()> {
    let node: Node = read_secret(config)?;
    let b = &node.binding;
    ensure!(
        valid(&b.target.id) && valid(&b.target.login),
        "invalid binding"
    );
    ensure!(
        path.file_name().and_then(|s| s.to_str()) == Some(&b.target.login),
        "dedicated filename must match login"
    );
    let dir = parent(path)?;
    checked_dir(dir)?;
    let _guard = lock(&dir.join(format!(".{}.lock", b.target.login)))?;
    let current = match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                !bootstrap
                    && meta.is_file()
                    && meta.uid() == rustix::process::geteuid().as_raw()
                    && meta.nlink() == 1
                    && meta.len() <= MAX as u64
                    && meta.mode() & 0o022 == 0,
                "unexpected file or bootstrap repeated"
            );
            Some(fs::read(path)?)
        }
        Err(e) if bootstrap && e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => bail!("cannot load managed file: {e} (first install requires --bootstrap)"),
    };
    let c = client(&node.url)?;
    let url = format!("{}/v1/targets/{}", node.url, b.target.id);
    let next: Envelope = decode(c.get(&url).bearer_auth(&node.token).send()?, MAX)?;
    let (m, update) = reconcile(b, &next, current.as_deref(), now())?;

    if let Some(data) = update {
        atomic(path, &data, 0o644, bootstrap)?;
        ensure!(fs::read(path)? == data, "readback mismatch");
    }
    println!("{} v{}: {} keys on disk", b.target.id, m.seq, m.keys.len());
    success(
        c.post(url)
            .bearer_auth(node.token)
            .json(&Receipt {
                seq: m.seq,
                digest: next.digest(),
            })
            .send()?,
    )
    .context("keys applied; receipt failed, run sync again")?;
    Ok(())
}
