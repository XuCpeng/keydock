use crate::{Trust, read_json};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, put},
};
use keydock::protocol::*;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
struct Saved {
    draft: Draft,
    release: Option<Release>,
    reports: BTreeMap<String, (Receipt, u64)>,
    events: Vec<String>,
}
impl Saved {
    fn seq(&self) -> u64 {
        self.release.as_ref().map_or(0, |r| r.seq)
    }
    fn feed(&self, id: &str) -> Option<&Feed> {
        self.release.as_ref()?.feeds.iter().find(|f| f.target == id)
    }
    fn event(&mut self, line: String) {
        self.events.insert(0, format!("{} {}", now(), line));
        self.events.truncate(60)
    }
}
type Shared = Arc<Service>;
struct Service {
    trust: Trust,
    db: Mutex<Connection>,
}
type HttpResult<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const DENY: StatusCode = StatusCode::UNAUTHORIZED;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const ERR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

fn auth(h: &HeaderMap, expected: &str) -> bool {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|s| bool::from(hash(s).as_bytes().ct_eq(expected.as_bytes())))
}
impl Service {
    fn change<T>(
        &self,
        write: bool,
        op: impl FnOnce(&mut Saved) -> HttpResult<T>,
    ) -> HttpResult<T> {
        let mut conn = self.db.lock().map_err(|_| ERR)?;
        let tx = conn.transaction().map_err(|_| ERR)?;
        let data: Vec<u8> = tx
            .query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))
            .map_err(|_| ERR)?;
        let mut state: Saved = serde_json::from_slice(&data).map_err(|_| ERR)?;
        let result = op(&mut state)?;
        if write {
            tx.execute(
                "UPDATE state SET data=? WHERE id=1",
                params![serde_json::to_vec(&state).map_err(|_| ERR)?],
            )
            .map_err(|_| ERR)?;
            tx.commit().map_err(|_| ERR)?;
        }
        Ok(result)
    }
}
async fn overview(State(s): State<Shared>, h: HeaderMap) -> HttpResult<Json<serde_json::Value>> {
    if !auth(&h, &s.trust.admin_hash) && !auth(&h, &s.trust.publish_hash) {
        return Err(DENY);
    }
    s.change(false, |db| {
        Ok(Json(serde_json::json!({
        "draft":db.draft, "seq":db.seq(),"published":db.release.as_ref().map(|r| &r.draft),
        "reports":db.reports,"events":db.events,"instance":s.trust.instance,"time":now()
        })))
    })
}
async fn draft(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(mut d): Json<Draft>,
) -> HttpResult<Json<Draft>> {
    if !auth(&h, &s.trust.admin_hash) {
        return Err(DENY);
    }
    d.policy.check().map_err(|_| BAD)?;
    s.change(true, |db| {
        if d.revision != db.draft.revision {
            return Err(CONFLICT);
        }
        if let Some(r) = &db.release {
            d.policy.transition(&r.draft.policy).map_err(|_| BAD)?;
        }
        d.revision += 1;
        db.draft = d.clone();
        db.event(format!("draft #{}", d.revision));
        Ok(Json(d))
    })
}
async fn publish(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(r): Json<Release>,
) -> HttpResult<StatusCode> {
    if !auth(&h, &s.trust.publish_hash) {
        return Err(DENY);
    }
    let policy = &r.draft.policy;
    policy.check().map_err(|_| BAD)?;
    if policy.targets.is_empty() || policy.targets.len() != r.feeds.len() {
        return Err(BAD);
    }
    for (target, f) in policy.targets.iter().zip(&r.feeds) {
        let m = f
            .envelope
            .verify(&Binding {
                instance: s.trust.instance.clone(),
                target: target.clone(),
                verify_key: s.trust.verify_key.clone(),
                minimum: 0,
                digest: String::new(),
            })
            .map_err(|_| BAD)?;
        if target.id != f.target
            || m.keys != policy.keys(target)
            || m.seq != r.seq
            || f.token_hash.len() != 64
        {
            return Err(BAD);
        }
    }
    s.change(true, |db| {
        if db.release.as_ref() == Some(&r) {
            return Ok(StatusCode::NO_CONTENT);
        }
        if r.draft != db.draft || r.seq <= db.seq() {
            return Err(CONFLICT);
        }
        if let Some(old) = &db.release {
            r.draft
                .policy
                .transition(&old.draft.policy)
                .map_err(|_| BAD)?;
        }
        db.event(format!(
            "published v{} · draft #{}",
            r.seq, r.draft.revision
        ));
        db.release = Some(r);
        Ok(StatusCode::NO_CONTENT)
    })
}
async fn fetch(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> HttpResult<Json<Envelope>> {
    s.change(false, |db| {
        let feed = db
            .feed(&id)
            .filter(|f| auth(&h, &f.token_hash))
            .ok_or(DENY)?;
        Ok(Json(feed.envelope.clone()))
    })
}
async fn report(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<Receipt>,
) -> HttpResult<StatusCode> {
    s.change(true, |db| {
        let feed = db
            .feed(&id)
            .filter(|f| auth(&h, &f.token_hash))
            .ok_or(DENY)?;
        if r.seq != db.seq() || feed.envelope.digest() != r.digest {
            return Err(CONFLICT);
        }
        db.reports.insert(id, (r, now()));
        Ok(StatusCode::NO_CONTENT)
    })
}

async fn headers(req: axum::extract::Request, next: middleware::Next) -> Response {
    if req.uri().path().starts_with("/v1/") {
        let credential = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if !credential.is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    let mut res = next.run(req).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        res.headers_mut()
            .insert(name, axum::http::HeaderValue::from_static(value));
    }
    res
}
pub async fn run(config: &std::path::Path, db: &std::path::Path, listen: SocketAddr) -> Result<()> {
    let trust: Trust = read_json(config)?;
    ensure!(
        trust.admin_hash.len() == 64
            && trust.publish_hash.len() == 64
            && trust.publish_hash != trust.admin_hash,
        "invalid trust file"
    );
    let conn = Connection::open(db)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY,instance TEXT NOT NULL,data BLOB NOT NULL) STRICT;")?;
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
    conn.execute(
        "INSERT OR IGNORE INTO state VALUES(1,?,?)",
        params![trust.instance, serde_json::to_vec(&initial)?],
    )?;
    let active: String =
        conn.query_row("SELECT instance FROM state WHERE id=1", [], |r| r.get(0))?;
    ensure!(active == trust.instance, "instance mismatch");
    let app = Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
                    .into_response()
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [("content-type", "text/css")],
                    include_str!("../web/app.css"),
                )
                    .into_response()
            }),
        )
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/v1/state", get(overview))
        .route("/v1/draft", put(draft))
        .route("/v1/release", put(publish))
        .route("/v1/targets/{id}", get(fetch).post(report))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn(headers))
        .with_state(Arc::new(Service {
            trust,
            db: Mutex::new(conn),
        }));
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!(
        "KeyDock {} on {}",
        env!("CARGO_PKG_VERSION"),
        listener.local_addr()?
    );
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            }
        })
        .await?;
    Ok(())
}
