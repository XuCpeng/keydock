//! V1 signs the exact JSON bytes, including a domain separation prefix.
mod manifest;
mod policy;
mod types;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
pub use manifest::{plan, reconcile};
pub use policy::valid;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
pub use types::*;

/// Individual node responses and rendered files have a separate, smaller budget.
pub const MAX_CONTROL: usize = 4 * 1024 * 1024;
pub const MAX: usize = 256 * 1024;
pub const WEEK: u64 = 604800;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn hash(b: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(b))
}

pub fn random() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    Ok(b)
}

pub fn token() -> Result<String> {
    Ok(hash(random()?))
}

pub fn bytes(s: &str) -> Result<[u8; 32]> {
    B64.decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}
