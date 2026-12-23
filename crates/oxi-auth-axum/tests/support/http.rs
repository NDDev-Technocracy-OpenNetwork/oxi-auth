//! Requests against an in-process router.

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::SET_COOKIE;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

pub async fn send_json(
    router: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: serde_json::Value,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    send_json_opt_peer(router, method, uri, None, headers, body).await
}

pub async fn send_json_from(
    router: &Router,
    method: &str,
    uri: &str,
    peer_ip: IpAddr,
    headers: &[(&str, &str)],
    body: serde_json::Value,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    send_json_opt_peer(router, method, uri, Some(peer_ip), headers, body).await
}

async fn send_json_opt_peer(
    router: &Router,
    method: &str,
    uri: &str,
    peer_ip: Option<IpAddr>,
    headers: &[(&str, &str)],
    body: serde_json::Value,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder
        .body(Body::from(serde_json::to_vec(&body).expect("json")))
        .expect("request");
    if let Some(ip) = peer_ip {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 40_000)));
    }
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, resp_headers, parsed)
}

/// Form POST of a browser that another site sent here: no cookies.
pub async fn send_form(
    router: &Router,
    uri: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", body.len())
        .header("host", "auth.example.test")
        .header("origin", "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from(body))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, resp_headers, parsed)
}

pub async fn send_get(
    router: &Router,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let mut builder = Request::builder().method("GET").uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::empty()).expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, resp_headers, parsed)
}

pub fn extract_cookie_pair(headers: &axum::http::HeaderMap) -> String {
    let raw = headers
        .get(SET_COOKIE)
        .expect("Set-Cookie present")
        .to_str()
        .expect("valid header");
    raw.split(';').next().expect("cookie pair").to_owned()
}

pub fn extract_named_cookie_pair(headers: &axum::http::HeaderMap, name: &str) -> String {
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = val.to_str()
            && let Some(pair) = raw.split(';').next()
            && pair.starts_with(&format!("{name}="))
        {
            return pair.to_owned();
        }
    }
    panic!("expected Set-Cookie for '{name}'");
}
