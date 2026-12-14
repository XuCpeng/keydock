//! Atomic, durable local files shared by the signer and synchronizer.
use anyhow::{Context, Result, ensure};
use rustix::{fs::OFlags, process::geteuid};
use serde::de::DeserializeOwned;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Secrets are never accepted through a symlink or group-readable backup.
pub(crate) fn read_secret<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "{} must be a private regular file owned by this user (chmod 600)",
        path.display()
    );
    ensure!(meta.len() <= 8 * 1024 * 1024, "secret file too large");
    Ok(serde_json::from_reader(std::io::BufReader::new(f))?)
}

pub(crate) fn checked_dir(dir: &Path) -> Result<()> {
    let meta = dir.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == geteuid().as_raw() && meta.mode() & 0o022 == 0,
        "directory must be owned by this user and not writable by others: {}",
        dir.display()
    );
    Ok(())
}

pub(crate) fn read_json<T: DeserializeOwned>(file: &Path) -> Result<T> {
    Ok(serde_json::from_reader(
        File::open(file)
            .with_context(|| file.display().to_string())?
            .take(8 * 1024 * 1024),
    )?)
}

pub(crate) fn parent(file: &Path) -> Result<&Path> {
    ensure!(file.file_name().is_some(), "invalid path");
    Ok(file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new(".")))
}

pub(crate) fn atomic(file: &Path, body: &[u8], mode: u32, create: bool) -> Result<()> {
    let dir = parent(file)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(body)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    if create {
        tmp.persist_noclobber(file)?;
    } else {
        tmp.persist(file)?;
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn lock(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)?;
    ensure!(f.metadata()?.is_file(), "invalid lock file");
    f.try_lock().context("already running")?;
    Ok(f)
}
