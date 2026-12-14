//! Command-line arguments and dispatch. No credentials are accepted on argv.
use crate::{
    server,
    signer::{export, init, publish, retry, review, status},
    sync::sync,
};
use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use keydock::parse_public_key;
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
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

pub(crate) fn run() -> Result<()> {
    match Args::parse().command {
        Command::Init { dir, url } => init(&dir, url),
        Command::Serve { trust, db, listen } => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(server::run(&trust, &db, listen)),
        Command::Status { dir } => status(&dir),
        Command::Review { dir } => review(&dir),
        Command::Publish {
            dir,
            review_hash,
            allow_clear,
        } => publish(&dir, review_hash, allow_clear),
        Command::Retry { dir } => retry(&dir),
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
            let line = line
                .strip_suffix("\r\n")
                .or_else(|| line.strip_suffix('\n'))
                .unwrap_or(&line);
            let key = parse_public_key(line).map_err(anyhow::Error::msg)?;
            println!("{}", key.fingerprint);
            Ok(())
        }
    }
}
