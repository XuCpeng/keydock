//! SQLite transactions run on the blocking pool. Node reads and acknowledgements
//! never deserialize the control-plane snapshot or another target's envelope.
use super::{CONFLICT, DENY, ERR, HttpResult, Trust, verify_release};
use anyhow::{Result, ensure};
use axum::http::StatusCode;
use keydock::protocol::{Draft, Envelope, Policy, Receipt, Release, now};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
pub(super) struct Saved {
    pub draft: Draft,
    pub release: Option<Release>,
    pub reports: BTreeMap<String, (Receipt, u64)>,
    pub events: Vec<String>,
}

impl Saved {
    pub fn seq(&self) -> u64 {
        self.release.as_ref().map_or(0, |r| r.seq)
    }

    pub fn event(&mut self, line: String) {
        self.events.insert(0, format!("{} {}", now(), line));
        self.events.truncate(60)
    }
}

fn load(conn: &Connection) -> Result<Saved> {
    let data: Vec<u8> = conn.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    Ok(serde_json::from_slice(&data)?)
}

fn index_feeds(tx: &Transaction, release: Option<&Release>) -> Result<()> {
    tx.execute("DELETE FROM feeds", [])?;
    if let Some(r) = release {
        let mut insert = tx.prepare_cached(
            "INSERT INTO feeds(target,token_hash,seq,digest,envelope) VALUES(?,?,?,?,?)",
        )?;
        for f in &r.feeds {
            insert.execute(params![
                f.target,
                f.token_hash,
                r.seq,
                f.envelope.digest(),
                serde_json::to_vec(&f.envelope)?
            ])?;
        }
    }
    Ok(())
}

fn db_error(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("keydock database error: {error}");
    ERR
}

#[derive(Clone)]
pub(super) struct Store(Arc<Mutex<Connection>>);

impl Store {
    pub fn open(path: &Path, trust: &Trust) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        let tx = conn.transaction()?;
        tx.execute_batch(include_str!("schema.sql"))?;
        let initial = Saved {
            draft: Draft {
                revision: 0,
                policy: Policy {
                    devices: vec![],
                    targets: vec![],
                },
            },
            release: None,
            reports: BTreeMap::new(),
            events: vec![],
        };
        tx.execute(
            "INSERT OR IGNORE INTO state VALUES(1,?,?)",
            params![trust.instance, serde_json::to_vec(&initial)?],
        )?;
        let active: String =
            tx.query_row("SELECT instance FROM state WHERE id=1", [], |r| r.get(0))?;
        ensure!(active == trust.instance, "instance mismatch");
        let state = load(&tx)?;
        state.draft.policy.check()?;
        if let Some(r) = &state.release {
            verify_release(trust, r)
                .map_err(|_| anyhow::anyhow!("cannot verify stored release"))?;
            state.draft.policy.transition(&r.draft.policy)?;
        }
        index_feeds(&tx, state.release.as_ref())?;
        for (id, (r, ts)) in state.reports {
            tx.execute(
                "INSERT OR IGNORE INTO receipts VALUES(?,?,?,?)",
                params![id, r.seq, r.digest, ts],
            )?;
        }
        tx.commit()?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    async fn transaction<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Transaction) -> HttpResult<T> + Send + 'static,
    ) -> HttpResult<T> {
        let handle = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = handle.lock().map_err(|_| ERR)?;
            let tx = conn.transaction().map_err(db_error)?;
            let result = op(&tx)?;
            tx.commit().map_err(db_error)?;
            Ok(result)
        })
        .await
        .map_err(db_error)?
    }

    pub async fn state(&self) -> HttpResult<Saved> {
        self.transaction(|tx| {
            let mut db = load(tx).map_err(db_error)?;
            let mut stmt = tx
                .prepare_cached("SELECT target,seq,digest,received FROM receipts")
                .map_err(db_error)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        (
                            Receipt {
                                seq: row.get(1)?,
                                digest: row.get(2)?,
                            },
                            row.get(3)?,
                        ),
                    ))
                })
                .map_err(db_error)?;
            for row in rows {
                let (id, data) = row.map_err(db_error)?;
                db.reports.insert(id, data);
            }
            Ok(db)
        })
        .await
    }

    pub async fn update<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut Saved) -> HttpResult<T> + Send + 'static,
    ) -> HttpResult<T> {
        self.transaction(move |tx| {
            let mut state = load(tx).map_err(db_error)?;
            let prev = state.seq();
            let result = op(&mut state)?;
            if state.seq() != prev {
                index_feeds(tx, state.release.as_ref()).map_err(db_error)?;
            }
            state.reports.clear();
            tx.execute(
                "UPDATE state SET data=? WHERE id=1",
                [serde_json::to_vec(&state).map_err(db_error)?],
            )
            .map_err(db_error)?;
            Ok(result)
        })
        .await
    }

    pub async fn fetch(&self, id: String, credential: String) -> HttpResult<Envelope> {
        self.transaction(move |tx| {
            authenticate(tx, &id, &credential)?;
            let bytes: Vec<u8> = tx
                .query_row("SELECT envelope FROM feeds WHERE target=?", [id], |r| {
                    r.get(0)
                })
                .map_err(db_error)?;
            serde_json::from_slice(&bytes).map_err(db_error)
        })
        .await
    }

    pub async fn report(
        &self,
        id: String,
        credential: String,
        r: Receipt,
    ) -> HttpResult<StatusCode> {
        // Match the active release and record its receipt in the same statement.
        const UPSERT_RECEIPT: &str = "
            INSERT INTO receipts(target, seq, digest, received)
            SELECT target, seq, digest, ? FROM feeds
            WHERE target = ? AND seq = ? AND digest = ?
            ON CONFLICT(target) DO UPDATE SET
                seq = excluded.seq,
                digest = excluded.digest,
                received = excluded.received";

        self.transaction(move |tx| {
            authenticate(tx, &id, &credential)?;
            let changed = tx
                .execute(UPSERT_RECEIPT, params![now(), id, r.seq, r.digest])
                .map_err(db_error)?;
            if changed == 0 {
                return Err(CONFLICT);
            }
            Ok(StatusCode::NO_CONTENT)
        })
        .await
    }
}

fn authenticate(tx: &Transaction, id: &str, credential: &str) -> HttpResult<()> {
    let expected: Option<String> = tx
        .query_row("SELECT token_hash FROM feeds WHERE target=?", [id], |row| {
            row.get(0)
        })
        .optional()
        .map_err(db_error)?;
    if !expected.is_some_and(|s| bool::from(s.as_bytes().ct_eq(credential.as_bytes()))) {
        return Err(DENY);
    }
    Ok(())
}
