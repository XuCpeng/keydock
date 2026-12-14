mod server;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use keydock::{parse_public_key, protocol::*};
use reqwest::{
    Url,
    blocking::{Client, Response},
    redirect,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Create a private signing directory and public server trust file
    Init { dir: PathBuf, url: String },
    /// Serve HTTP behind TLS or on loopback
    Serve {
        trust: PathBuf,
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
    },
    /// Check server identity, local signing sequence and remote draft counts
    Status { dir: PathBuf },
    /// Inspect current draft, showing exact per-account grant changes
    Review { dir: PathBuf },
    /// Sign precisely the reviewed draft and upload it
    Publish {
        dir: PathBuf,
        review_hash: String,
        #[arg(long)]
        allow_clear: bool,
    },
    /// Retry delivery of the last signed release without signing again
    Retry { dir: PathBuf },
    /// Generate an individual target's private bootstrap file
    Export {
        dir: PathBuf,
        target: String,
        output: PathBuf,
    },
    /// Update a dedicated file. Bootstrap must only be used once
    Sync {
        config: PathBuf,
        output: PathBuf,
        #[arg(long)]
        bootstrap: bool,
    },
    /// Validate one Ed25519 public key on stdin
    Fingerprint,
}
#[derive(Serialize, Deserialize)]
struct Trust {
    instance: String,
    verify_key: String,
    admin_hash: String,
    publish_hash: String,
}
#[derive(Serialize, Deserialize)]
struct Owner {
    url: String,
    seed: String,
    publisher: String,
    trust: Trust,
    credentials: BTreeMap<String, String>,
    latest: Option<Release>,
}
#[derive(Deserialize)]
struct View {
    draft: Draft,
    instance: String,
    seq: u64,
}
fn read_json<T: DeserializeOwned>(file: &Path) -> Result<T> {
    Ok(serde_json::from_reader(
        File::open(file)
            .with_context(|| file.display().to_string())?
            .take(8 * 1024 * 1024),
    )?)
}
fn parent(file: &Path) -> Result<&Path> {
    ensure!(file.file_name().is_some(), "invalid path");
    Ok(file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new(".")))
}
fn atomic(file: &Path, body: &[u8], mode: u32, create: bool) -> Result<()> {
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
fn lock(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)?;
    fs2::FileExt::try_lock_exclusive(&f).context("already running")?;
    Ok(f)
}
fn validate_url(url: &str) -> Result<()> {
    let u = Url::parse(url)?;
    ensure!(
        u.path() == "/"
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && (u.scheme() == "https"
                || (u.scheme() == "http"
                    && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))),
        "use an HTTPS origin or loopback HTTP"
    );
    Ok(())
}
fn client(url: &str) -> Result<Client> {
    validate_url(url)?;
    Ok(Client::builder()
        .timeout(Duration::from_secs(20))
        .no_proxy()
        .redirect(redirect::Policy::none())
        .build()?)
}
fn success(res: Response) -> Result<Response> {
    ensure!(
        res.status().is_success(),
        "HTTP {} (409: refresh and review the draft again)",
        res.status()
    );
    Ok(res)
}
fn decode<T: DeserializeOwned>(r: Response) -> Result<T> {
    let mut buf = vec![];
    success(r)?.take((MAX + 1) as u64).read_to_end(&mut buf)?;
    ensure!(buf.len() <= MAX, "response too large");
    Ok(serde_json::from_slice(&buf)?)
}
fn init(dir: &Path, url: String) -> Result<()> {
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
    read_json(&dir.join("owner.json"))
}
fn view(o: &Owner) -> Result<View> {
    let v: View = decode(
        client(&o.url)?
            .get(format!("{}/v1/state", o.url))
            .bearer_auth(&o.publisher)
            .send()?,
    )?;
    ensure!(v.instance == o.trust.instance, "unexpected server instance");
    Ok(v)
}
fn inspect(o: &Owner) -> Result<(Draft, String, bool)> {
    let v = view(o)?;
    let prev = o.latest.as_ref();
    let old = prev.map(|r| &r.draft.policy);
    let last = prev.map_or(0, |r| r.seq);
    ensure!(
        v.seq <= last,
        "local state behind server; recover latest signing directory"
    );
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
    let digest = hash(serde_json::to_vec(&(&o.trust.instance, last, &v.draft))?);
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
    Ok((v.draft, digest, clear))
}
fn deliver(o: &Owner) -> Result<()> {
    let r = o.latest.as_ref().context("no release")?;
    success(
        client(&o.url)?
            .put(format!("{}/v1/release", o.url))
            .bearer_auth(&o.publisher)
            .json(r)
            .send()?,
    )?;
    println!("Published v{}", r.seq);
    Ok(())
}
fn publish(dir: &Path, expected: String, allow_clear: bool) -> Result<()> {
    let _guard = lock(&dir.join("publish.lock"))?;
    let mut o = owner(dir)?;
    let (draft, digest, clear) = inspect(&o)?;
    ensure!(expected == digest, "review hash mismatch");
    ensure!(!clear || allow_clear, "explicit --allow-clear required");
    let seq = o.latest.as_ref().map_or(1, |r| r.seq + 1);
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
        let credential = o.credentials.entry(t.id.clone()).or_insert(token()?);
        feeds.push(Feed {
            target: t.id.clone(),
            token_hash: hash(credential),
            envelope: Envelope::sign(&m, &signer)?,
        });
    }
    o.latest = Some(Release { draft, seq, feeds });
    let raw = serde_json::to_vec(&o)?;
    ensure!(raw.len() < 4 * 1024 * 1024, "release too large");
    atomic(&dir.join("owner.json"), &raw, 0o600, false)?;
    atomic(
        &dir.join(format!("release-{seq}.json")),
        &serde_json::to_vec(&o.latest)?,
        0o600,
        true,
    )?;
    deliver(&o)
}
fn export(dir: &Path, id: String, path: &Path) -> Result<()> {
    let o = owner(dir)?;
    let r = o.latest.context("publish first")?;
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
fn sync(config: &Path, path: &Path, bootstrap: bool) -> Result<()> {
    let node: Node = read_json(config)?;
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
    ensure!(
        dir.metadata()?.permissions().mode() & 0o022 == 0,
        "unsafe managed directory"
    );
    let _guard = lock(&dir.join(format!(".{}.lock", b.target.login)))?;
    let current = match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                !bootstrap
                    && meta.is_file()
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
    let next: Envelope = decode(c.get(&url).bearer_auth(&node.token).send()?)?;
    let update = plan(b, &next, current.as_deref(), now())?;
    let m = next.verify(b)?;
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
fn main() -> Result<()> {
    match Args::parse().command {
        Command::Init { dir, url } => init(&dir, url),
        Command::Serve { trust, db, listen } => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(server::run(&trust, &db, listen)),
        Command::Status { dir } => {
            let o = owner(&dir)?;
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
        Command::Review { dir } => inspect(&owner(&dir)?).map(|_| ()),
        Command::Publish {
            dir,
            review_hash,
            allow_clear,
        } => publish(&dir, review_hash, allow_clear),
        Command::Retry { dir } => deliver(&owner(&dir)?),
        Command::Export {
            dir,
            target,
            output,
        } => export(&dir, target, &output),
        Command::Sync {
            config,
            output,
            bootstrap,
        } => sync(&config, &output, bootstrap),
        Command::Fingerprint => {
            let mut line = String::new();
            io::stdin().take(4099).read_to_string(&mut line)?;
            ensure!(line.len() <= 4098, "key too long");
            let key = parse_public_key(line.trim_end_matches(['\r', '\n']))
                .map_err(anyhow::Error::msg)?;
            println!("{}", key.fingerprint);
            Ok(())
        }
    }
}
