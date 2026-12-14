#![forbid(unsafe_code)]
mod cli;
mod files;
mod http;
mod server;
mod signer;
mod sync;

fn main() -> anyhow::Result<()> {
    cli::run()
}
