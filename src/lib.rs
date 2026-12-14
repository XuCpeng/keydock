//! Shared public-key validation and the signed KeyDock v1 protocol.
#![forbid(unsafe_code)]

pub mod protocol;
mod public_key;
pub use public_key::{PublicKey, parse_public_key};
