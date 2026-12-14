//! Authenticated client requests stay on the configured origin.
use anyhow::{Result, ensure};
use reqwest::{
    Url,
    blocking::{Client, Response},
    redirect,
};
use serde::de::DeserializeOwned;
use std::{io::Read, time::Duration};

pub(crate) fn validate_url(url: &str) -> Result<()> {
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

pub(crate) fn client(url: &str) -> Result<Client> {
    validate_url(url)?;
    Ok(Client::builder()
        .timeout(Duration::from_secs(20))
        .no_proxy()
        .redirect(redirect::Policy::none())
        .build()?)
}

pub(crate) fn success(res: Response) -> Result<Response> {
    let status = res.status();
    let hint = match status.as_u16() {
        401 => "check credentials",
        409 => "state changed; refresh before retrying",
        422 => "invalid request; check policy and binding",
        429 => "rate limit exceeded",
        _ => "unexpected response from relay",
    };
    ensure!(status.is_success(), "HTTP {status}: {hint}");
    Ok(res)
}

pub(crate) fn decode<T: DeserializeOwned>(r: Response, limit: usize) -> Result<T> {
    let mut buf = vec![];
    success(r)?.take((limit + 1) as u64).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "response too large");
    Ok(serde_json::from_slice(&buf)?)
}
