//! Common rules for the offline reviewer, relay and OpenSSH synchronizer.
use crate::parse_public_key;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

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
pub fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

macro_rules! record {
 ($name:ident {$($field:ident:$ty:ty),*$(,)?})=>{
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 pub struct $name {$(pub $field:$ty),*}
 };
}
record!(Device{name:String,key:String,targets:Vec<String>});
record!(Target {
    id: String,
    login: String
});
record!(Policy{devices:Vec<Device>,targets:Vec<Target>});
record!(Draft {
    revision: u64,
    policy: Policy
});
record!(Manifest{version:u8,instance:String,target:Target,seq:u64,issued:u64,apply_before:u64,clear:bool,keys:Vec<String>});
record!(Envelope {
    payload: String,
    signature: String
});
record!(Binding {
    instance: String,
    target: Target,
    verify_key: String,
    minimum: u64,
    digest: String
});
record!(Feed {
    target: String,
    token_hash: String,
    envelope: Envelope
});
record!(Release{draft:Draft,seq:u64,feeds:Vec<Feed>});
record!(Receipt {
    seq: u64,
    digest: String
});
record!(Node {
    url: String,
    binding: Binding,
    token: String
});

impl Policy {
    pub fn check(&self) -> Result<()> {
        ensure!(
            self.targets.len() <= 100 && self.devices.len() <= 128,
            "limit: 100 targets, 128 devices"
        );
        let mut ids = BTreeSet::new();
        for t in &self.targets {
            ensure!(
                valid(&t.id) && valid(&t.login) && ids.insert(&t.id),
                "invalid or duplicate target"
            );
        }
        let (mut names, mut keys) = (BTreeSet::new(), BTreeSet::new());
        for d in &self.devices {
            ensure!(
                valid(&d.name) && names.insert(&d.name),
                "invalid or duplicate device"
            );
            let k = parse_public_key(&d.key).map_err(anyhow::Error::msg)?;
            ensure!(
                k.authorized_line == d.key && keys.insert(k.fingerprint),
                "expected unique canonical keys without comments"
            );
            ensure!(
                d.targets.len() <= ids.len()
                    && d.targets.iter().all(|id| ids.contains(id))
                    && d.targets.iter().collect::<BTreeSet<_>>().len() == d.targets.len(),
                "invalid assignment"
            );
        }
        Ok(())
    }
    pub fn keys(&self, t: &Target) -> Vec<String> {
        let mut k: Vec<_> = self
            .devices
            .iter()
            .filter(|d| d.targets.contains(&t.id))
            .map(|d| d.key.clone())
            .collect();
        k.sort();
        k
    }
    pub fn transition(&self, old: &Policy) -> Result<()> {
        self.check()?;
        ensure!(
            old.targets.iter().all(|t| self.targets.contains(t)),
            "targets are permanent: clear grants to retire; use a fresh ID for another account"
        );
        Ok(())
    }
}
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
            return Ok(None);
        }
    }
    ensure!(
        m.issued <= clock.saturating_add(300) && clock <= m.apply_before,
        "stale or future update"
    );
    Ok(Some(next.render(&m)?))
}
