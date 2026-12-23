//! A server that stops at a chosen request.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_sdk_s3::config::http::{HttpRequest, HttpResponse};
use aws_sdk_s3::config::{HttpClient, RuntimeComponents, SharedHttpClient};
use aws_sdk_s3::error::ConnectorError;
use aws_sdk_s3::primitives::SdkBody;
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpConnector,
};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Break {
    /// The request does not leave the server.
    Before,
    /// The storage does what it was asked, and the answer is lost.
    After,
    /// The request waits for [`Faults::release`], and everything goes on after it.
    Pause,
}

/// The first `whole` requests go through, the next one breaks, and nothing goes through after it.
#[derive(Debug)]
pub struct Faults {
    whole: usize,
    how: Break,
    /// When set, pauses the first request whose method and URI match instead of request `whole`.
    pause_on: Option<(&'static str, &'static str)>,
    /// When set, rewrites the first matching `ListObjectVersions` XML response body once.
    rewrite_list_once: Option<(String, String)>,
    seen: AtomicUsize,
    arrived: Semaphore,
    gate: Semaphore,
}

impl Faults {
    /// The server stands at the chosen request.
    pub fn is_reached(&self) -> bool {
        self.seen.load(Ordering::SeqCst) > self.whole
    }

    /// Wait until the chosen request has reached the gate.
    pub async fn reached(&self) {
        self.arrived.acquire().await.unwrap().forget();
    }

    pub fn release(&self) {
        self.gate.add_permits(1);
    }

    pub fn after(whole: usize, how: Break) -> Arc<Self> {
        Arc::new(Self {
            whole,
            how,
            pause_on: None,
            rewrite_list_once: None,
            seen: AtomicUsize::new(0),
            arrived: Semaphore::new(0),
            gate: Semaphore::new(0),
        })
    }

    pub fn pause_on(method: &'static str, fragment: &'static str) -> Arc<Self> {
        Arc::new(Self {
            whole: 0,
            how: Break::Pause,
            pause_on: Some((method, fragment)),
            rewrite_list_once: None,
            seen: AtomicUsize::new(0),
            arrived: Semaphore::new(0),
            gate: Semaphore::new(0),
        })
    }

    /// Mutates the first `ListObjectVersions` XML response containing `needle` by replacing it
    /// with `replacement`, leaving subsequent responses untouched.
    pub fn rewrite_list_once(
        needle: impl Into<String>,
        replacement: impl Into<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            whole: 0,
            how: Break::Pause,
            pause_on: None,
            rewrite_list_once: Some((needle.into(), replacement.into())),
            seen: AtomicUsize::new(0),
            arrived: Semaphore::new(0),
            gate: Semaphore::new(0),
        })
    }

    /// How many times the configured fault fired.
    pub fn fired(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
pub struct Flaky {
    inner: SharedHttpClient,
    faults: Arc<Faults>,
}

impl Flaky {
    pub const fn new(inner: SharedHttpClient, faults: Arc<Faults>) -> Self {
        Self { inner, faults }
    }
}

impl HttpClient for Flaky {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(FlakyConnector {
            inner: self.inner.http_connector(settings, components),
            faults: self.faults.clone(),
        })
    }
}

#[derive(Debug)]
struct FlakyConnector {
    inner: SharedHttpConnector,
    faults: Arc<Faults>,
}

impl HttpConnector for FlakyConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let lost = || -> Result<HttpResponse, ConnectorError> {
            // Not a network failure: the client would send it again, and the server is dead.
            Err(ConnectorError::other("the server has stopped".into(), None))
        };
        if let Some((needle, replacement)) = &self.faults.rewrite_list_once {
            let is_list_versions = request.method() == "GET" && request.uri().contains("versions");
            let sent = self.inner.call(request);
            if !is_list_versions {
                return sent;
            }
            let needle = needle.clone();
            let replacement = replacement.clone();
            let faults = self.faults.clone();
            return HttpConnectorFuture::new(async move {
                let mut response = sent.await?;
                if let Some(bytes) = response.body().bytes()
                    && let Ok(xml) = std::str::from_utf8(bytes)
                    && xml.contains(&needle)
                    && faults
                        .seen
                        .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    let mutated = xml.replacen(&needle, &replacement, 1);
                    response.headers_mut().remove("content-length");
                    *response.body_mut() = SdkBody::from(mutated.into_bytes());
                }
                Ok(response)
            });
        }
        if let Some((method, fragment)) = self.faults.pause_on {
            if request.method() == method
                && request.uri().contains(fragment)
                && self.faults.seen.fetch_add(1, Ordering::SeqCst) == 0
            {
                return pause(self.inner.clone(), self.faults.clone(), request);
            }
            return self.inner.call(request);
        }
        let at = self.faults.seen.fetch_add(1, Ordering::SeqCst);
        if self.faults.how == Break::Pause && at == self.faults.whole {
            return pause(self.inner.clone(), self.faults.clone(), request);
        }
        if at < self.faults.whole || self.faults.how == Break::Pause {
            return self.inner.call(request);
        }
        if at > self.faults.whole || self.faults.how == Break::Before {
            return HttpConnectorFuture::ready(lost());
        }
        let sent = self.inner.call(request);
        HttpConnectorFuture::new(async move {
            sent.await?;
            lost()
        })
    }
}

fn pause(
    inner: SharedHttpConnector,
    faults: Arc<Faults>,
    request: HttpRequest,
) -> HttpConnectorFuture {
    faults.arrived.add_permits(1);
    HttpConnectorFuture::new(async move {
        faults
            .gate
            .acquire()
            .await
            .map_err(|e| ConnectorError::other(e.into(), None))?
            .forget();
        inner.call(request).await
    })
}
