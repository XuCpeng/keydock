//! HTTP authorization and relay endpoints. The relay never has the signing seed.
mod store;
use crate::{files::read_json, signer::Trust};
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
use std::{net::SocketAddr, sync::Arc};
use store::Store;
use subtle::ConstantTimeEq;

type Shared = Arc<Service>;

struct Service {
    trust: Trust,
    db: Store,
}
type HttpResult<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const DENY: StatusCode = StatusCode::UNAUTHORIZED;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const ERR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

fn credential(headers: &HeaderMap) -> HttpResult<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(hash)
        .ok_or(DENY)
}

async fn overview(State(s): State<Shared>) -> HttpResult<Json<serde_json::Value>> {
    let db = s.db.state().await?;
    Ok(Json(serde_json::json!({
        "draft": db.draft,
        "seq": db.seq(),
        "published": db.release.as_ref().map(|r| &r.draft),
        "reports": db.reports,
        "events": db.events,
        "instance": s.trust.instance,
        "time": now()
    })))
}

async fn draft(State(s): State<Shared>, Json(mut d): Json<Draft>) -> HttpResult<Json<Draft>> {
    d.policy.check().map_err(|_| BAD)?;
    s.db.update(move |db| {
        if d.revision != db.draft.revision {
            return Err(CONFLICT);
        }
        if let Some(r) = &db.release {
            d.policy.transition(&r.draft.policy).map_err(|_| BAD)?;
        }
        d.revision = d.revision.checked_add(1).ok_or(CONFLICT)?;
        db.draft = d.clone();
        db.event(format!("draft #{}", d.revision));
        Ok(Json(d))
    })
    .await
}

async fn publish(State(s): State<Shared>, Json(r): Json<Release>) -> HttpResult<StatusCode> {
    let relay = s.clone();
    let r = tokio::task::spawn_blocking(move || {
        verify_release(&relay.trust, &r)?;
        Ok::<_, StatusCode>(r)
    })
    .await
    .map_err(|_| ERR)??;
    s.db.update(move |db| {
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
    .await
}

fn is_digest(v: &str) -> bool {
    v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_release(trust: &Trust, r: &Release) -> HttpResult<()> {
    let policy = &r.draft.policy;
    policy.check().map_err(|_| BAD)?;
    if r.seq > i64::MAX as u64 || policy.targets.is_empty() || policy.targets.len() != r.feeds.len()
    {
        return Err(BAD);
    }
    for (target, f) in policy.targets.iter().zip(&r.feeds) {
        let m = f
            .envelope
            .verify(&Binding {
                instance: trust.instance.clone(),
                target: target.clone(),
                verify_key: trust.verify_key.clone(),
                minimum: 0,
                digest: String::new(),
            })
            .map_err(|_| BAD)?;
        if target.id != f.target
            || m.keys != policy.keys(target)
            || m.seq != r.seq
            || !is_digest(&f.token_hash)
        {
            return Err(BAD);
        }
    }
    Ok(())
}

async fn fetch(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> HttpResult<Json<Envelope>> {
    s.db.fetch(id, credential(&h)?).await.map(Json)
}

async fn report(
    State(s): State<Shared>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<Receipt>,
) -> HttpResult<StatusCode> {
    if !is_digest(&r.digest) || r.seq > i64::MAX as u64 {
        return Err(BAD);
    }
    s.db.report(id, credential(&h)?, r).await
}

async fn authorize(
    State(s): State<Shared>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> HttpResult<Response> {
    let headers = req.headers();
    let secret = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| is_digest(s))
        .ok_or(DENY)?;
    let digest = hash(secret);
    let matches = |expected: &str| bool::from(digest.as_bytes().ct_eq(expected.as_bytes()));
    let allowed = match req.uri().path() {
        "/v1/state" => matches(&s.trust.admin_hash) || matches(&s.trust.publish_hash),
        "/v1/draft" => matches(&s.trust.admin_hash),
        "/v1/release" => matches(&s.trust.publish_hash),
        // Per-target credentials are checked under the same transaction as the operation.
        path if path.starts_with("/v1/targets/") => true,
        _ => false,
    };
    if !allowed {
        return Err(DENY);
    }
    Ok(next.run(req).await)
}

async fn headers(req: axum::extract::Request, next: middleware::Next) -> Response {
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
        is_digest(&trust.admin_hash)
            && is_digest(&trust.publish_hash)
            && is_digest(&trust.instance)
            && ed25519_dalek::VerifyingKey::from_bytes(&bytes(&trust.verify_key)?).is_ok()
            && trust.publish_hash != trust.admin_hash,
        "invalid trust file"
    );
    let db = Store::open(db, &trust)?;
    let state = Arc::new(Service { trust, db });
    let api = Router::new()
        .route("/v1/state", get(overview))
        .route("/v1/draft", put(draft))
        .route("/v1/release", put(publish))
        .route(
            "/v1/targets/{id}",
            get(fetch).post(report).layer(DefaultBodyLimit::max(1024)),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                Html(
                    include_str!("../../web/index.html")
                        .replace("{{VERSION}}", env!("CARGO_PKG_VERSION")),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    include_str!("../../web/app.js"),
                )
                    .into_response()
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [("content-type", "text/css")],
                    include_str!("../../web/app.css"),
                )
                    .into_response()
            }),
        )
        .route("/healthz", get(|| async { "ok\n" }))
        .merge(api)
        .layer(DefaultBodyLimit::max(MAX_CONTROL))
        .layer(middleware::from_fn(headers))
        .with_state(state);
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
