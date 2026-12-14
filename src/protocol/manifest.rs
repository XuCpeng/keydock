//! Verify the signature, binding, monotonic version and local file before replacing anything.
use super::{Binding, Envelope, MAX, Manifest, WEEK, bytes, hash};
use crate::parse_public_key;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
const PREFIX: &[u8] = b"keydock/manifest/v1\0";

fn message(raw: &[u8]) -> Vec<u8> {
    [PREFIX, raw].concat()
}

impl Envelope {
    pub fn sign(m: &Manifest, k: &SigningKey) -> Result<Self> {
        let raw = serde_json::to_vec(m)?;
        Ok(Self {
            payload: B64.encode(&raw),
            signature: B64.encode(k.sign(&message(&raw)).to_bytes()),
        })
    }

    pub fn digest(&self) -> String {
        hash(self.payload.as_bytes())
    }

    pub fn verify(&self, b: &Binding) -> Result<Manifest> {
        ensure!(
            self.payload.len() <= MAX && self.signature.len() == 88,
            "invalid envelope length"
        );
        let raw = B64.decode(&self.payload)?;
        VerifyingKey::from_bytes(&bytes(&b.verify_key)?)?
            .verify_strict(
                &message(&raw),
                &Signature::from_slice(&B64.decode(&self.signature)?)?,
            )
            .context("signature rejected")?;
        let m: Manifest = serde_json::from_slice(&raw)?;
        ensure!(
            m.version == 1
                && m.instance == b.instance
                && m.target == b.target
                && m.seq > 0
                && m.seq >= b.minimum,
            "incorrect target, version or sequence"
        );
        ensure!(
            m.seq != b.minimum || self.digest() == b.digest,
            "pinned digest mismatch"
        );
        ensure!(
            m.issued.checked_add(WEEK) == Some(m.apply_before),
            "invalid lifetime"
        );
        ensure!(
            m.keys.len() <= 128
                && m.clear == m.keys.is_empty()
                && m.keys.windows(2).all(|w| w[0] < w[1]),
            "invalid key set"
        );
        for key in &m.keys {
            ensure!(
                parse_public_key(key)
                    .map_err(anyhow::Error::msg)?
                    .authorized_line
                    == *key,
                "invalid key"
            )
        }
        Ok(m)
    }

    pub fn render(&self, m: &Manifest) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        for chunk in B64.encode(serde_json::to_vec(self)?).as_bytes().chunks(128) {
            buf.extend(b"# keydock-v1 ");
            buf.extend(chunk);
            buf.push(b'\n');
        }
        for key in &m.keys {
            buf.extend(key.as_bytes());
            buf.push(b'\n')
        }
        ensure!(buf.len() <= MAX, "oversized authorization file");
        Ok(buf)
    }
}

pub fn plan(
    b: &Binding,
    next: &Envelope,
    current: Option<&[u8]>,
    clock: u64,
) -> Result<Option<Vec<u8>>> {
    Ok(reconcile(b, next, current, clock)?.1)
}

pub fn reconcile(
    b: &Binding,
    next: &Envelope,
    current: Option<&[u8]>,
    clock: u64,
) -> Result<(Manifest, Option<Vec<u8>>)> {
    let m = next.verify(b)?;
    if let Some(file) = current {
        ensure!(file.len() <= MAX, "managed file too large");
        let encoded: String = std::str::from_utf8(file)?
            .lines()
            .map_while(|s| s.strip_prefix("# keydock-v1 "))
            .collect();
        let previous: Envelope =
            serde_json::from_slice(&B64.decode(encoded)?).context("bad local state")?;
        let old = previous.verify(b)?;
        ensure!(previous.render(&old)? == file, "local file modified");
        if old.seq > m.seq {
            bail!("rollback refused")
        }
        if old.seq == m.seq {
            ensure!(previous == *next, "sequence conflict");
            return Ok((m, None));
        }
    }
    ensure!(
        m.issued <= clock.saturating_add(300) && clock <= m.apply_before,
        "stale or future update"
    );
    let output = next.render(&m)?;
    Ok((m, Some(output)))
}
