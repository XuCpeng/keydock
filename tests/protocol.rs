use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use keydock::protocol::*;

fn sample(seq: u64) -> (Binding, Manifest, SigningKey) {
    let signer = SigningKey::from_bytes(&[8; 32]);
    let mut wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    wire.extend(signer.verifying_key().as_bytes());
    let b = Binding {
        instance: "test".into(),
        target: Target {
            id: "alpha".into(),
            login: "guest".into(),
        },
        verify_key: STANDARD.encode(signer.verifying_key().as_bytes()),
        minimum: 1,
        digest: "other".into(),
    };
    let m = Manifest {
        version: 1,
        instance: b.instance.clone(),
        target: b.target.clone(),
        seq,
        issued: 1000,
        apply_before: 1000 + WEEK,
        clear: false,
        keys: vec![format!("ssh-ed25519 {}", STANDARD.encode(wire))],
    };
    (b, m, signer)
}
#[test]
fn strict_binding_and_signature() {
    let (b, m, k) = sample(2);
    let e = Envelope::sign(&m, &k).unwrap();
    assert_eq!(e.verify(&b).unwrap(), m);
    for field in 0..5 {
        let mut other = b.clone();
        match field {
            0 => other.instance.push('x'),
            1 => other.target.login.push('x'),
            2 => other.target.id.push('x'),
            3 => other.minimum = 2,
            _ => {
                other.verify_key =
                    STANDARD.encode(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes())
            }
        };
        assert!(e.verify(&other).is_err());
    }
    let mut altered = e.clone();
    altered.payload.replace_range(0..1, "A");
    assert!(altered.verify(&b).is_err());
}
#[test]
fn no_rollback_conflict_or_disk_drift() {
    let (b, mut m, k) = sample(3);
    let old = Envelope::sign(&m, &k).unwrap();
    let disk = plan(&b, &old, None, 1000).unwrap().unwrap();
    assert!(plan(&b, &old, Some(&disk), 900000).unwrap().is_none());
    let mut edited = disk.clone();
    edited.push(b' ');
    assert!(plan(&b, &old, Some(&edited), 1000).is_err());
    m.keys.clear();
    m.clear = true;
    for seq in [2, 3, 4] {
        m.seq = seq;
        let e = Envelope::sign(&m, &k).unwrap();
        let r = plan(&b, &e, Some(&disk), 1000);
        assert_eq!(r.is_ok(), seq == 4);
        if let Ok(Some(v)) = r {
            assert!(
                std::str::from_utf8(&v)
                    .unwrap()
                    .lines()
                    .all(|line| line.starts_with('#'))
            )
        }
    }
}
#[test]
fn no_unintended_clear_or_stale_bootstrap() {
    let (b, mut m, k) = sample(2);
    let e = Envelope::sign(&m, &k).unwrap();
    for clock in [600, 1001 + WEEK] {
        assert!(plan(&b, &e, None, clock).is_err())
    }
    m.keys.push(m.keys[0].clone());
    assert!(Envelope::sign(&m, &k).unwrap().verify(&b).is_err());
    m.keys.clear();
    assert!(Envelope::sign(&m, &k).unwrap().verify(&b).is_err());
}
#[test]
fn target_ids_are_never_rebound() {
    let (b, m, _) = sample(2);
    let mut p = Policy {
        devices: vec![Device {
            name: "dev".into(),
            key: m.keys[0].clone(),
            targets: vec!["alpha".into()],
        }],
        targets: vec![b.target],
    };
    p.check().unwrap();
    let old = p.clone();
    p.targets[0].login = "other".into();
    assert!(p.transition(&old).is_err());
    p.devices[0].targets.push("bogus".into());
    assert!(p.check().is_err());
}
