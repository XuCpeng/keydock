//! Draft validation and per-account grant compilation.
use super::{Policy, Target};
use crate::parse_public_key;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

pub fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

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
