//! Structural validation of one OpenSSH Ed25519 public key, not proof of possession.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq)]
pub struct PublicKey {
    pub fingerprint: String,
    pub authorized_line: String,
}

pub fn parse_public_key(line: &str) -> Result<PublicKey, &'static str> {
    if line.len() > 4096 || line.chars().any(|c| c.is_control() && c != '\t') {
        return Err("expected a single public key line");
    }
    let mut parts = line.split_ascii_whitespace();
    if parts.next() != Some("ssh-ed25519") {
        return Err("only plain ssh-ed25519 keys are supported");
    }
    let blob = parts.next().ok_or("missing SSH key blob")?;
    let bytes = STANDARD.decode(blob).map_err(|_| "invalid base64")?;
    const PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    if bytes.len() != PREFIX.len() + 32 || !bytes.starts_with(PREFIX) {
        return Err("invalid Ed25519 wire format");
    }
    if bytes[PREFIX.len()..].iter().all(|&b| b == 0) {
        return Err("zero key");
    }
    Ok(PublicKey {
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&bytes))),
        authorized_line: format!("ssh-ed25519 {}", STANDARD.encode(bytes)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> String {
        let mut data = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        data.extend(1..=32);
        format!("ssh-ed25519 {}", STANDARD.encode(data))
    }
    #[test]
    fn drops_untrusted_comment() {
        let line = example();
        assert_eq!(
            parse_public_key(&format!("{line} example"))
                .unwrap()
                .authorized_line,
            line
        );
    }
    #[test]
    fn rejects_options_and_multiple_lines() {
        let line = example();
        for bad in [
            format!("restrict {line}"),
            format!("{line}\n{line}"),
            format!("{line}\0"),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
        ] {
            assert!(parse_public_key(&bad).is_err());
        }
    }
    #[test]
    fn rejects_corrupt_blobs() {
        for bad in [
            "ssh-ed25519 ?".into(),
            "ssh-ed25519 YQ==".into(),
            example() + "AAAA",
            example().replacen("AAAA", "BBBB", 1),
        ] {
            assert!(parse_public_key(&bad).is_err());
        }
    }
}

pub mod protocol;
