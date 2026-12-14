//! Trusted local policy review, signing and delivery. Only trust.json goes to the relay.
use crate::{
    files::{atomic, checked_dir, lock, read_secret},
    http::{client, decode, success, validate_url},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use keydock::{parse_public_key, protocol::*};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, os::unix::fs::DirBuilderExt, path::Path};

#[derive(Serialize, Deserialize)]
pub(crate) struct Trust {
    pub(crate) instance: String,
    pub(crate) verify_key: String,
    pub(crate) admin_hash: String,
    pub(crate) publish_hash: String,
}

#[derive(Serialize, Deserialize)]
struct Owner {
    url: String,
    seed: String,
    publisher: String,
    trust: Trust,
    credentials: BTreeMap<String, String>,
    latest: Option<Release>,
    // The sequence advances before network I/O. Keep the acknowledged baseline
    // separately so an interrupted upload never looks like a successful grant.
    #[serde(default)]
    confirmed: Option<u64>,
}

#[derive(Deserialize)]
struct View {
    draft: Draft,
    instance: String,
    seq: u64,
}

pub(crate) fn init(dir: &Path, url: String) -> Result<()> {
    let url = url.trim_end_matches('/').to_string();
    validate_url(&url)?;
    let seed = random()?;
    let admin = token()?;
    let publisher = token()?;
    let trust = Trust {
        instance: token()?,
        verify_key: B64.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()),
        admin_hash: hash(&admin),
        publish_hash: hash(&publisher),
    };
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let o = Owner {
        url,
        seed: B64.encode(seed),
        publisher,
        trust,
        credentials: BTreeMap::new(),
        latest: None,
        confirmed: Some(0),
    };
    atomic(
        &dir.join("owner.json"),
        &serde_json::to_vec(&o)?,
        0o600,
        true,
    )?;
    atomic(
        &dir.join("admin.token"),
        format!("{admin}\n").as_bytes(),
        0o600,
        true,
    )?;
    atomic(
        &dir.join("trust.json"),
        &serde_json::to_vec(&o.trust)?,
        0o600,
        true,
    )?;
    println!("Copy only trust.json to the server. Back up this directory securely.");
    Ok(())
}

fn owner(dir: &Path) -> Result<Owner> {
    checked_dir(dir)?;
    let o: Owner = read_secret(&dir.join("owner.json"))?;
    let seed = SigningKey::from_bytes(&bytes(&o.seed)?);
    ensure!(
        seed.verifying_key().to_bytes() == bytes(&o.trust.verify_key)?
            && hash(&o.publisher) == o.trust.publish_hash,
        "inconsistent signing identity"
    );
    Ok(o)
}

fn view(o: &Owner) -> Result<View> {
    let v: View = decode(
        client(&o.url)?
            .get(format!("{}/v1/state", o.url))
            .bearer_auth(&o.publisher)
            .send()?,
        MAX_CONTROL,
    )?;
    ensure!(v.instance == o.trust.instance, "unexpected server instance");
    Ok(v)
}

fn inspect(dir: &Path, o: &Owner) -> Result<(Draft, String, bool, u64)> {
    let v = view(o)?;
    let prev = o.latest.as_ref();

    let last = prev.map_or(0, |r| r.seq);
    ensure!(
        v.seq <= last,
        "local state behind server; recover latest signing directory"
    );
    ensure!(
        v.seq >= o.confirmed.unwrap_or(0),
        "relay is behind the last acknowledged release; restore relay or retry"
    );
    let prior: Release;
    let old = if v.seq == last {
        prev.map(|r| &r.draft.policy)
    } else if v.seq == 0 {
        None
    } else {
        prior = read_secret(&dir.join(format!("release-{}.json", v.seq)))?;
        ensure!(prior.seq == v.seq, "archive sequence mismatch");
        prior.draft.policy.check()?;
        Some(&prior.draft.policy)
    };
    if v.seq < last {
        eprintln!(
            "Warning: local v{last} is ahead of relay v{}. Retry to redeliver.",
            v.seq
        )
    }
    let p = &v.draft.policy;
    p.check()?;
    ensure!(!p.targets.is_empty(), "add a target first");
    if let Some(old) = old {
        p.transition(old)?;
    }
    let digest = hash(serde_json::to_vec(&(
        &o.trust.instance,
        last,
        v.seq,
        &v.draft,
    ))?);
    let mut clear = false;
    for d in &p.devices {
        println!(
            "Device {} {} => {:?}",
            d.name,
            parse_public_key(&d.key)
                .map_err(anyhow::Error::msg)?
                .fingerprint,
            d.targets
        )
    }
    for t in &p.targets {
        let before = old.map(|p| p.keys(t)).unwrap_or_default();
        let after = p.keys(t);
        println!("{} / {} ({} keys)", t.id, t.login, after.len());
        for k in before.iter().filter(|k| !after.contains(k)) {
            println!(
                "  - {}",
                parse_public_key(k).map_err(anyhow::Error::msg)?.fingerprint
            )
        }
        for k in after.iter().filter(|k| !before.contains(k)) {
            println!(
                "  + {}",
                parse_public_key(k).map_err(anyhow::Error::msg)?.fingerprint
            )
        }
        if after.is_empty() {
            println!("  CLEAR all managed keys");
            clear = true;
        }
    }
    println!("Review SHA256: {digest}");
    if clear {
        println!("Verify recovery access before adding --allow-clear.")
    }
    Ok((v.draft, digest, clear, v.seq))
}

fn deliver(dir: &Path, o: &mut Owner) -> Result<()> {
    let r = o.latest.as_ref().context("no release")?;
    success(
        client(&o.url)?
            .put(format!("{}/v1/release", o.url))
            .bearer_auth(&o.publisher)
            .json(r)
            .send()?,
    )?;
    let seq = r.seq;
    o.confirmed = Some(seq);
    atomic(
        &dir.join("owner.json"),
        &serde_json::to_vec(o)?,
        0o600,
        false,
    )?;
    println!("Published v{seq}");
    Ok(())
}

pub(crate) fn publish(dir: &Path, expected: String, allow_clear: bool) -> Result<()> {
    checked_dir(dir)?;
    let _guard = lock(&dir.join("publish.lock"))?;
    let mut o = owner(dir)?;
    let (draft, digest, clear, relay_seq) = inspect(dir, &o)?;
    o.confirmed = Some(relay_seq);
    ensure!(expected == digest, "review hash mismatch");
    ensure!(!clear || allow_clear, "explicit --allow-clear required");
    let seq = o
        .latest
        .as_ref()
        .map_or(0, |r| r.seq)
        .checked_add(1)
        .context("sequence exhausted")?;
    ensure!(seq <= i64::MAX as u64, "sequence exhausted");
    ensure!(
        !dir.join(format!("release-{seq}.json")).try_exists()?,
        "release already archived; recover signing state"
    );
    let issued = now();
    let mut feeds = vec![];
    let signer = SigningKey::from_bytes(&bytes(&o.seed)?);
    for t in &draft.policy.targets {
        let keys = draft.policy.keys(t);
        let m = Manifest {
            version: 1,
            instance: o.trust.instance.clone(),
            target: t.clone(),
            seq,
            issued,
            apply_before: issued + WEEK,
            clear: keys.is_empty(),
            keys,
        };
        let credential = match o.credentials.entry(t.id.clone()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(token()?),
        };
        feeds.push(Feed {
            target: t.id.clone(),
            token_hash: hash(credential),
            envelope: Envelope::sign(&m, &signer)?,
        });
    }
    o.latest = Some(Release { draft, seq, feeds });
    let raw = serde_json::to_vec(&o)?;
    ensure!(raw.len() < MAX_CONTROL, "release too large");
    atomic(&dir.join("owner.json"), &raw, 0o600, false)?;
    atomic(
        &dir.join(format!("release-{seq}.json")),
        &serde_json::to_vec(&o.latest)?,
        0o600,
        true,
    )?;
    deliver(dir, &mut o)
}

pub(crate) fn export(dir: &Path, id: String, path: &Path) -> Result<()> {
    let o = owner(dir)?;
    let r = o.latest.as_ref().context("publish first")?;
    // Legacy signers persisted no acknowledgement. Check the relay once per
    // export until retry or publish writes a new local acknowledgement.
    let confirmed = match o.confirmed {
        Some(seq) => seq,
        None => view(&o)?.seq,
    };
    ensure!(
        confirmed == r.seq,
        "delivery not confirmed; retry before exporting a new binding"
    );
    let f = r
        .feeds
        .iter()
        .find(|f| f.target == id)
        .context("unknown ID")?;
    let target = r
        .draft
        .policy
        .targets
        .iter()
        .find(|t| t.id == id)
        .context("unknown target")?;
    let node = Node {
        url: o.url,
        token: o.credentials.get(&id).context("missing token")?.clone(),
        binding: Binding {
            instance: o.trust.instance,
            verify_key: o.trust.verify_key,
            target: target.clone(),
            minimum: r.seq,
            digest: f.envelope.digest(),
        },
    };
    atomic(path, &serde_json::to_vec(&node)?, 0o600, true)
}

pub(crate) fn status(dir: &Path) -> Result<()> {
    let o = owner(dir)?;
    let v = view(&o)?;
    println!(
        "{} · signer v{} · relay v{} · draft #{} · {} devices · {} targets",
        o.url,
        o.latest.as_ref().map_or(0, |r| r.seq),
        v.seq,
        v.draft.revision,
        v.draft.policy.devices.len(),
        v.draft.policy.targets.len()
    );
    Ok(())
}

pub(crate) fn review(dir: &Path) -> Result<()> {
    inspect(dir, &owner(dir)?).map(|_| ())
}

pub(crate) fn retry(dir: &Path) -> Result<()> {
    checked_dir(dir)?;
    let _guard = lock(&dir.join("publish.lock"))?;
    deliver(dir, &mut owner(dir)?)
}
