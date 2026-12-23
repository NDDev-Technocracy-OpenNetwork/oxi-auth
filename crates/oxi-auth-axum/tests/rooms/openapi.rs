//! OpenAPI contract coverage against the live Axum router.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::ALLOW;
use axum::http::{Method, Request, StatusCode};
use tower::ServiceExt;
use utoipa::openapi::HttpMethod;

use crate::support::{TestEnv, send_get};

async fn router_operations(router: &Router) -> BTreeSet<(String, String)> {
    let debug = format!("{router:?}");
    let (_, paths) = debug.split_once("Node { paths: ").expect("path table");
    let (paths, _) = paths.split_once("fallback_router").expect("table end");
    let mut ops = BTreeSet::new();
    for raw_path in paths.split('"').filter(|text| text.starts_with('/')) {
        let probe_path = raw_path
            .split('/')
            .map(|part| {
                if part.starts_with('{') {
                    "00000000-0000-0000-0000-000000000001"
                } else {
                    part
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        assert!(
            !probe_path.contains('{'),
            "give the OpenAPI test a probe value for {probe_path}"
        );
        let request = Request::builder().method("PROBE").uri(&probe_path);
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{probe_path}"
        );
        for method in response.headers()[ALLOW].to_str().unwrap().split(',') {
            let parsed: Method = method.trim().parse().unwrap();
            if parsed == Method::HEAD {
                continue;
            }
            ops.insert((raw_path.to_owned(), parsed.as_str().to_owned()));
        }
    }
    ops
}

#[tokio::test]
async fn live_router_methods_match_openapi_and_no_openapi_route_is_exposed() {
    let env = TestEnv::start().await;

    // /openapi.json is NOT exposed over HTTP by default.
    let (status, _, _) = send_get(&env.app, "/openapi.json", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let live_ops = router_operations(&env.app).await;
    let spec = oxi_auth_axum::openapi();

    let mut spec_ops = BTreeSet::new();
    for path in spec.paths.paths.keys() {
        let mut count = 0usize;
        for (method, name) in [
            (HttpMethod::Get, "GET"),
            (HttpMethod::Post, "POST"),
            (HttpMethod::Put, "PUT"),
            (HttpMethod::Patch, "PATCH"),
            (HttpMethod::Delete, "DELETE"),
        ] {
            if spec.paths.get_path_operation(path, method).is_some() {
                spec_ops.insert((path.clone(), name.to_owned()));
                count += 1;
            }
        }
        assert!(count > 0, "OpenAPI path '{path}' has no operations");
    }

    let missing: Vec<_> = live_ops.difference(&spec_ops).collect();
    let extra: Vec<_> = spec_ops.difference(&live_ops).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "live router operations diverged from OpenAPI!\nmissing: {missing:?}\nextra: {extra:?}"
    );
}
