//! Zero-PII technical telemetry, W3C trace propagation, strict allowlist projection,
//! and AWS-LC `rustls` crypto provider initialization built on standard public crates
//! (`tracing`, `tracing-subscriber`, `rustls`, `axum`, `http`, `tower`, `uuid`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::extract::MatchedPath;
use http::header::{HeaderName, HeaderValue};
use http::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tower::{Layer, Service};
use tracing::field::{Field, Visit};
use tracing::{Event, Instrument, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context as LayerContext, Layer as TracingLayer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use url::Url;
use uuid::Uuid;

/// Canonical W3C `traceparent` header name.
pub const TRACEPARENT_HEADER: HeaderName = HeaderName::from_static("traceparent");
/// Canonical `x-request-id` header name.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Approved bounded field names permitted through [`AllowlistProjection`].
pub const ALLOWED_EVENT_FIELDS: [&str; 10] = [
    "service_alias",
    "build",
    "route_template",
    "method",
    "status_class",
    "latency_bucket",
    "error_category",
    "slot",
    "release_digest",
    "trace_id",
];

/// Errors returned by telemetry configuration, perimeter validation, or TLS initialization.
#[derive(Debug, Error)]
pub enum TelemetryError {
    /// Compliance profile or scrub profile string is unknown or conflicting.
    #[error("invalid compliance configuration: {0}")]
    InvalidCompliance(String),

    /// Destination or perimeter validation failed closed.
    #[error("telemetry perimeter denied destination: {0}")]
    Perimeter(String),

    /// Another non-AWS-LC process-wide `rustls` CryptoProvider was already installed.
    #[error("a non-AWS-LC rustls CryptoProvider is already installed as the process default")]
    UnexpectedIncumbentProvider,

    /// Subscriber or configuration validation error.
    #[error("telemetry initialization error: {0}")]
    Init(String),
}

/// Outcome of verifying or installing the process-wide AWS-LC `rustls` crypto provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProviderStatus {
    /// AWS-LC was installed as the default process crypto provider by this call.
    InstalledByUs,
    /// AWS-LC was already installed as the default process crypto provider.
    AlreadyInstalledAwsLc,
}

fn is_aws_lc_provider(provider: &rustls::crypto::CryptoProvider) -> bool {
    let reference = rustls::crypto::aws_lc_rs::default_provider();
    format!("{provider:?}") == format!("{reference:?}")
}

/// Installs the `rustls` AWS-LC crypto provider once and verifies no non-AWS-LC incumbent exists.
pub fn install_aws_lc_provider() -> Result<TlsProviderStatus, TelemetryError> {
    if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
        return if is_aws_lc_provider(existing) {
            Ok(TlsProviderStatus::AlreadyInstalledAwsLc)
        } else {
            Err(TelemetryError::UnexpectedIncumbentProvider)
        };
    }

    match rustls::crypto::aws_lc_rs::default_provider().install_default() {
        Ok(()) => Ok(TlsProviderStatus::InstalledByUs),
        Err(_) => match rustls::crypto::CryptoProvider::get_default() {
            Some(existing) if is_aws_lc_provider(existing) => {
                Ok(TlsProviderStatus::AlreadyInstalledAwsLc)
            }
            _ => Err(TelemetryError::UnexpectedIncumbentProvider),
        },
    }
}

/// Data-residency and telemetry minimization profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceProfile {
    /// Lab / non-personal workload. Secret redaction still applies.
    None,
    /// GDPR technical safeguards: strict allowlist projection plus secret redaction.
    Gdpr,
    /// Kazakhstan Law 94-V strict residency and allowlist projection profile.
    KzPdStrict,
    /// Russian Federation 152-FZ strict residency and allowlist projection profile.
    RuFz152Strict,
}

impl ComplianceProfile {
    /// Canonical kebab-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gdpr => "gdpr",
            Self::KzPdStrict => "kz-pd-strict",
            Self::RuFz152Strict => "ru-fz152-strict",
        }
    }

    /// Whether positive allowlist projection drops all unapproved fields before output.
    #[must_use]
    pub const fn requires_strict_projection(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Mandatory primary residency region if the profile restricts telemetry geography.
    #[must_use]
    pub const fn required_region(self) -> Option<ResidencyRegion> {
        match self {
            Self::None | Self::Gdpr => None,
            Self::KzPdStrict => Some(ResidencyRegion::Kz),
            Self::RuFz152Strict => Some(ResidencyRegion::Rf),
        }
    }
}

impl fmt::Display for ComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ComplianceProfile {
    type Err = TelemetryError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "gdpr" => Ok(Self::Gdpr),
            "kz-pd-strict" => Ok(Self::KzPdStrict),
            "ru-fz152-strict" => Ok(Self::RuFz152Strict),
            other => Err(TelemetryError::InvalidCompliance(format!(
                "unknown compliance profile '{other}'; expected none|gdpr|kz-pd-strict|ru-fz152-strict"
            ))),
        }
    }
}

/// Geographic residency jurisdiction attached to a destination or perimeter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResidencyRegion {
    Rf,
    Kz,
    Eu,
    Us,
    Other(String),
}

impl fmt::Display for ResidencyRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rf => f.write_str("rf"),
            Self::Kz => f.write_str("kz"),
            Self::Eu => f.write_str("eu"),
            Self::Us => f.write_str("us"),
            Self::Other(code) => f.write_str(code),
        }
    }
}

/// Category of outbound telemetry destination validated by [`TelemetryPerimeter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DestinationKind {
    OtlpCollector,
    MetricsSink,
    EgressService,
}

/// Positive allowlist entry for an isolated project telemetry destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedDestination {
    pub destination_id: String,
    pub kind: DestinationKind,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub region: ResidencyRegion,
    pub operator_evidence: String,
    pub project_binding: Option<String>,
    #[serde(default)]
    pub allow_insecure_local_collector: bool,
    #[serde(default)]
    pub performs_collection_storage: bool,
}

/// Trust perimeter governing where outbound telemetry connections may terminate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum TelemetryPerimeter {
    /// Default local/dev perimeter: forbids outbound telemetry under strict residency profiles.
    LocalDefault,
    /// Project-isolated boundary with explicit positive destination allowlist.
    ProjectIsolated {
        project_id: String,
        allowed_region: ResidencyRegion,
        allowed_destinations: Vec<AllowedDestination>,
    },
}

/// Optional OTLP gRPC collector endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpConfig {
    pub endpoint: String,
}

impl OtlpConfig {
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }
}

/// Closed HTTP/RPC/job method domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProjectedMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Grpc,
    Job,
    Other,
}

impl ProjectedMethod {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "HEAD" => Some(Self::Head),
            "OPTIONS" => Some(Self::Options),
            "GRPC" => Some(Self::Grpc),
            "JOB" => Some(Self::Job),
            "OTHER" => Some(Self::Other),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Grpc => "GRPC",
            Self::Job => "JOB",
            Self::Other => "OTHER",
        }
    }
}

/// Closed response/outcome status class domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusClass {
    #[serde(rename = "1xx")]
    Info1xx,
    #[serde(rename = "2xx")]
    Success2xx,
    #[serde(rename = "3xx")]
    Redirect3xx,
    #[serde(rename = "4xx")]
    ClientError4xx,
    #[serde(rename = "5xx")]
    ServerError5xx,
    Ok,
    Error,
    Timeout,
    Cancelled,
}

impl StatusClass {
    #[must_use]
    pub const fn from_http_status(code: u16) -> Self {
        match code {
            100..=199 => Self::Info1xx,
            200..=299 => Self::Success2xx,
            300..=399 => Self::Redirect3xx,
            400..=499 => Self::ClientError4xx,
            500..=599 => Self::ServerError5xx,
            _ => Self::Error,
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1xx" => Some(Self::Info1xx),
            "2xx" => Some(Self::Success2xx),
            "3xx" => Some(Self::Redirect3xx),
            "4xx" => Some(Self::ClientError4xx),
            "5xx" => Some(Self::ServerError5xx),
            "ok" => Some(Self::Ok),
            "error" => Some(Self::Error),
            "timeout" => Some(Self::Timeout),
            "cancelled" | "canceled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info1xx => "1xx",
            Self::Success2xx => "2xx",
            Self::Redirect3xx => "3xx",
            Self::ClientError4xx => "4xx",
            Self::ServerError5xx => "5xx",
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Closed latency bucket domain avoiding high-cardinality timing leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyBucket {
    Lt10ms,
    Ms10To50,
    Ms50To250,
    Ms250To1000,
    S1To5,
    Gt5s,
}

impl LatencyBucket {
    #[must_use]
    pub const fn from_duration(duration: Duration) -> Self {
        let ms = duration.as_millis();
        if ms < 10 {
            Self::Lt10ms
        } else if ms < 50 {
            Self::Ms10To50
        } else if ms < 250 {
            Self::Ms50To250
        } else if ms < 1_000 {
            Self::Ms250To1000
        } else if ms < 5_000 {
            Self::S1To5
        } else {
            Self::Gt5s
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "lt_10ms" => Some(Self::Lt10ms),
            "10_50ms" | "ms10_to50" => Some(Self::Ms10To50),
            "50_250ms" | "ms50_to250" => Some(Self::Ms50To250),
            "250_1000ms" | "ms250_to1000" => Some(Self::Ms250To1000),
            "1_5s" | "s1_to5" => Some(Self::S1To5),
            "gt_5s" => Some(Self::Gt5s),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lt10ms => "lt_10ms",
            Self::Ms10To50 => "10_50ms",
            Self::Ms50To250 => "50_250ms",
            Self::Ms250To1000 => "250_1000ms",
            Self::S1To5 => "1_5s",
            Self::Gt5s => "gt_5s",
        }
    }
}

/// Closed deployment slot domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentSlot {
    Blue,
    Green,
    Canary,
    Primary,
    Worker,
    Local,
}

impl DeploymentSlot {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blue" => Some(Self::Blue),
            "green" => Some(Self::Green),
            "canary" => Some(Self::Canary),
            "primary" => Some(Self::Primary),
            "worker" => Some(Self::Worker),
            "local" => Some(Self::Local),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
            Self::Canary => "canary",
            Self::Primary => "primary",
            Self::Worker => "worker",
            Self::Local => "local",
        }
    }
}

/// Closed error category domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Validation,
    Auth,
    Forbidden,
    NotFound,
    Conflict,
    RateLimited,
    Upstream,
    Database,
    Timeout,
    Internal,
    Config,
    Perimeter,
    Unknown,
}

impl ErrorCategory {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "validation" => Some(Self::Validation),
            "auth" => Some(Self::Auth),
            "forbidden" => Some(Self::Forbidden),
            "not_found" => Some(Self::NotFound),
            "conflict" => Some(Self::Conflict),
            "rate_limited" => Some(Self::RateLimited),
            "upstream" => Some(Self::Upstream),
            "database" => Some(Self::Database),
            "timeout" => Some(Self::Timeout),
            "internal" => Some(Self::Internal),
            "config" => Some(Self::Config),
            "perimeter" => Some(Self::Perimeter),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Auth => "auth",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::RateLimited => "rate_limited",
            Self::Upstream => "upstream",
            Self::Database => "database",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
            Self::Config => "config",
            Self::Perimeter => "perimeter",
            Self::Unknown => "unknown",
        }
    }
}

/// Reconstructed bounded technical event containing only approved fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<ProjectedMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_class: Option<StatusClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_bucket: Option<LatencyBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_category: Option<ErrorCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<DeploymentSlot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub dropped_fields: usize,
    pub rejected_values: usize,
}

impl ProjectedEvent {
    #[must_use]
    pub fn to_field_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        if let Some(v) = &self.service_alias {
            map.insert("service_alias".to_owned(), v.clone());
        }
        if let Some(v) = &self.build {
            map.insert("build".to_owned(), v.clone());
        }
        if let Some(v) = &self.route_template {
            map.insert("route_template".to_owned(), v.clone());
        }
        if let Some(v) = self.method {
            map.insert("method".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.status_class {
            map.insert("status_class".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.latency_bucket {
            map.insert("latency_bucket".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.error_category {
            map.insert("error_category".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = self.slot {
            map.insert("slot".to_owned(), v.as_str().to_owned());
        }
        if let Some(v) = &self.release_digest {
            map.insert("release_digest".to_owned(), v.clone());
        }
        if let Some(v) = &self.trace_id {
            map.insert("trace_id".to_owned(), v.clone());
        }
        map
    }
}

/// Pure-Rust redactor for secrets, credentials, JWTs, emails, and private keys.
#[derive(Debug, Clone, Default)]
pub struct Scrubber;

impl Scrubber {
    #[must_use]
    pub fn scrub_text(&self, input: &str) -> String {
        if contains_sensitive_pattern(input) {
            "[REDACTED]".to_owned()
        } else {
            input.to_owned()
        }
    }

    #[must_use]
    pub fn scrub_kv(&self, key: &str, value: &str) -> String {
        let lower = key.to_ascii_lowercase();
        let sensitive_key = [
            "password",
            "passwd",
            "secret",
            "token",
            "authorization",
            "cookie",
            "api_key",
            "apikey",
            "private_key",
            "email",
            "phone",
            "client_ip",
            "person_id",
            "tenant_id",
            "session_id",
            "telegram_id",
            "user_id",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        if sensitive_key {
            "[REDACTED]".to_owned()
        } else {
            self.scrub_text(value)
        }
    }
}

fn contains_sensitive_pattern(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        return true;
    }
    if lower.contains("bearer ")
        || lower.contains("basic ")
        || lower.contains("password=")
        || lower.contains("secret=")
        || lower.contains("token=")
        || lower.contains("authorization:")
        || lower.contains("oxi_agent_")
        || lower.contains("oxi_service_")
        || lower.contains("oxi_operator_")
        || lower.contains("oxi_rt_")
        || lower.contains("oxi_tc_")
    {
        return true;
    }
    if [
        "person_id",
        "tenant_id",
        "session_id",
        "telegram_id",
        "user_id",
    ]
    .iter()
    .any(|key| lower.contains(key))
    {
        return true;
    }
    // A value can also arrive under an otherwise permitted build or service label.
    for part in input.split([' ', '/', '=', ',', '[', ']', '"']) {
        if part.parse::<std::net::IpAddr>().is_ok()
            || part.parse::<std::net::SocketAddr>().is_ok()
            || Uuid::try_parse(part).is_ok()
            || (part
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')'))
                && part.bytes().filter(u8::is_ascii_digit).count() >= 7)
        {
            return true;
        }
    }
    // Detect JWTs (three base64url segments starting with eyJ) or emails.
    for word in input.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')) {
        if word.starts_with("eyJ") && word.split('.').count() == 3 && word.len() >= 24 {
            return true;
        }
        if let Some((local, domain)) = word.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            return true;
        }
    }
    false
}

/// Validates and projects technical events exclusively from [`ALLOWED_EVENT_FIELDS`].
#[derive(Debug, Clone, Default)]
pub struct AllowlistProjection {
    scrubber: Scrubber,
}

impl AllowlistProjection {
    #[must_use]
    pub const fn new(scrubber: Scrubber) -> Self {
        Self { scrubber }
    }

    #[must_use]
    pub const fn scrubber(&self) -> &Scrubber {
        &self.scrubber
    }

    #[must_use]
    pub fn is_allowed_field(field: &str) -> bool {
        ALLOWED_EVENT_FIELDS.contains(&field)
    }

    #[must_use]
    pub fn validate_field(&self, field: &str, raw_value: &str) -> Option<String> {
        let trimmed = raw_value.trim();
        if trimmed.is_empty() {
            return None;
        }
        if field != "trace_id" && self.scrubber.scrub_text(trimmed) != trimmed {
            return None;
        }
        match field {
            "service_alias" => validate_service_alias(trimmed),
            "build" => validate_build(trimmed),
            "route_template" => validate_route_template(trimmed),
            "method" => ProjectedMethod::parse(trimmed).map(|m| m.as_str().to_owned()),
            "status_class" => StatusClass::parse(trimmed).map(|s| s.as_str().to_owned()),
            "latency_bucket" => LatencyBucket::parse(trimmed).map(|l| l.as_str().to_owned()),
            "error_category" => ErrorCategory::parse(trimmed).map(|e| e.as_str().to_owned()),
            "slot" => DeploymentSlot::parse(trimmed).map(|s| s.as_str().to_owned()),
            "release_digest" => validate_release_digest(trimmed),
            "trace_id" => validate_trace_id(trimmed),
            _ => None,
        }
    }

    #[must_use]
    pub fn project_json(&self, value: &Value) -> ProjectedEvent {
        let Some(obj) = value.as_object() else {
            return ProjectedEvent {
                dropped_fields: 1,
                ..ProjectedEvent::default()
            };
        };
        let mut out = ProjectedEvent::default();
        for (key, val) in obj {
            if !Self::is_allowed_field(key) {
                out.dropped_fields += 1;
                continue;
            }
            let Some(raw_str) = val.as_str() else {
                out.rejected_values += 1;
                continue;
            };
            let Some(valid) = self.validate_field(key, raw_str) else {
                out.rejected_values += 1;
                continue;
            };
            match key.as_str() {
                "service_alias" => out.service_alias = Some(valid),
                "build" => out.build = Some(valid),
                "route_template" => out.route_template = Some(valid),
                "method" => out.method = ProjectedMethod::parse(&valid),
                "status_class" => out.status_class = StatusClass::parse(&valid),
                "latency_bucket" => out.latency_bucket = LatencyBucket::parse(&valid),
                "error_category" => out.error_category = ErrorCategory::parse(&valid),
                "slot" => out.slot = DeploymentSlot::parse(&valid),
                "release_digest" => out.release_digest = Some(valid),
                "trace_id" => out.trace_id = Some(valid),
                _ => out.dropped_fields += 1,
            }
        }
        out
    }
}

/// Validates a `service_alias` slug (`[a-z0-9][a-z0-9._-]{0,63}`).
#[must_use]
pub fn validate_service_alias(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let mut chars = s.chars();
    let first = chars.next()?;
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return None;
    }
    if chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a `build` identifier (`[A-Za-z0-9._+-]{1,64}`).
#[must_use]
pub fn validate_build(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a `release_digest` identifier (`[A-Za-z0-9:._-]{1,96}`).
#[must_use]
pub fn validate_release_digest(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 {
        return None;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Validates a W3C 128-bit lowercase hexadecimal `trace_id` (rejecting all-zero IDs).
#[must_use]
pub fn validate_trace_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() != 32 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if !lower.bytes().all(|b| b.is_ascii_hexdigit()) || lower.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(lower)
}

/// Validates a normalized route template (e.g. `/v1/auth/login` or `/v1/auth/roles/{role_id}`).
#[must_use]
pub fn validate_route_template(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || !s.starts_with('/') {
        return None;
    }
    if s.contains('?') || s.contains('#') || s.contains('%') || s.contains('@') || s.contains("..")
    {
        return None;
    }
    if !s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '_' | '-' | '.' | ':' | '{' | '}' | '<' | '>')
    }) {
        return None;
    }
    for segment in s.split('/').filter(|seg| !seg.is_empty()) {
        let is_param = (segment.starts_with('{') && segment.ends_with('}'))
            || segment.starts_with(':')
            || (segment.starts_with('<') && segment.ends_with('>'));
        if is_param {
            continue;
        }
        if segment.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if looks_like_uuid_or_opaque_id(segment) {
            return None;
        }
    }
    Some(s.to_owned())
}

fn looks_like_uuid_or_opaque_id(segment: &str) -> bool {
    if segment.len() == 36 {
        let parts: Vec<&str> = segment.split('-').collect();
        if parts.len() == 5
            && parts
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
            && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        {
            return true;
        }
    }
    segment.len() >= 16 && segment.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Complete validated configuration for initializing technical telemetry.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub service_alias: String,
    pub build: String,
    pub slot: Option<DeploymentSlot>,
    pub release_digest: Option<String>,
    pub compliance: ComplianceProfile,
    pub perimeter: TelemetryPerimeter,
    pub enable_network: bool,
    pub otlp: Option<OtlpConfig>,
}

impl TelemetryConfig {
    #[must_use]
    pub fn offline(
        service_alias: impl Into<String>,
        compliance: ComplianceProfile,
        perimeter: TelemetryPerimeter,
    ) -> Self {
        Self {
            service_alias: service_alias.into(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
            slot: None,
            release_digest: None,
            compliance,
            perimeter,
            enable_network: false,
            otlp: None,
        }
    }

    pub fn build_projection(&self) -> Result<AllowlistProjection, TelemetryError> {
        Ok(AllowlistProjection::new(Scrubber))
    }

    pub fn validate(&self) -> Result<ValidatedTelemetryPlan, TelemetryError> {
        let service_alias = validate_service_alias(&self.service_alias).ok_or_else(|| {
            TelemetryError::Init(format!(
                "invalid service_alias '{}' (expected [a-z0-9][a-z0-9._-]{{0,63}})",
                self.service_alias
            ))
        })?;
        let build = validate_build(&self.build).ok_or_else(|| {
            TelemetryError::Init(format!("invalid build identifier '{}'", self.build))
        })?;
        if let Some(digest) = &self.release_digest
            && validate_release_digest(digest).is_none()
        {
            return Err(TelemetryError::Init(
                "invalid release_digest format".to_owned(),
            ));
        }
        if self.enable_network
            && let Some(otlp) = &self.otlp
        {
            validate_otlp_destination(&self.perimeter, self.compliance, &otlp.endpoint)?;
        }
        Ok(ValidatedTelemetryPlan {
            service_alias,
            build,
            compliance: self.compliance,
            network_enabled: self.enable_network,
        })
    }
}

fn validate_otlp_destination(
    perimeter: &TelemetryPerimeter,
    compliance: ComplianceProfile,
    raw_endpoint: &str,
) -> Result<(), TelemetryError> {
    let parsed = Url::parse(raw_endpoint)
        .map_err(|_| TelemetryError::Perimeter("invalid OTLP endpoint URL".to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TelemetryError::Perimeter(
            "OTLP endpoint must not contain embedded credentials".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| TelemetryError::Perimeter("OTLP endpoint missing host".to_owned()))?;
    match perimeter {
        TelemetryPerimeter::LocalDefault => {
            if let Some(region) = compliance.required_region() {
                return Err(TelemetryError::Perimeter(format!(
                    "strict compliance profile '{}' requires ProjectIsolated perimeter with region '{}' for outbound OTLP destination '{}'",
                    compliance, region, host
                )));
            }
            if !matches!(parsed.scheme(), "https" | "http") {
                return Err(TelemetryError::Perimeter(
                    "OTLP endpoint must use http or https".to_owned(),
                ));
            }
            Ok(())
        }
        TelemetryPerimeter::ProjectIsolated {
            project_id,
            allowed_region,
            allowed_destinations,
        } => {
            if let Some(required) = compliance.required_region()
                && required != *allowed_region
            {
                return Err(TelemetryError::Perimeter(format!(
                    "perimeter region '{allowed_region}' does not match required compliance region '{required}'"
                )));
            }
            let effective_port = parsed.port_or_known_default();
            let matched = allowed_destinations.iter().any(|entry| {
                entry.kind == DestinationKind::OtlpCollector
                    && entry.scheme.eq_ignore_ascii_case(parsed.scheme())
                    && entry.host.eq_ignore_ascii_case(host)
                    && (entry.port.is_none() || entry.port == effective_port)
                    && entry.region == *allowed_region
                    && !entry.operator_evidence.trim().is_empty()
                    && entry.project_binding.as_deref() == Some(project_id.as_str())
                    && (entry.scheme.eq_ignore_ascii_case("https")
                        || entry.allow_insecure_local_collector)
            });
            if !matched {
                return Err(TelemetryError::Perimeter(format!(
                    "OTLP destination '{host}' is not positively allowlisted for project '{project_id}'"
                )));
            }
            Ok(())
        }
    }
}

/// Fail-closed pre-flight validation result returned by [`TelemetryConfig::validate`].
#[derive(Debug, Clone)]
pub struct ValidatedTelemetryPlan {
    pub service_alias: String,
    pub build: String,
    pub compliance: ComplianceProfile,
    pub network_enabled: bool,
}

/// Live telemetry guard returned by [`init`].
pub struct TelemetryGuard {
    compliance: ComplianceProfile,
    projection: Arc<AllowlistProjection>,
    network_enabled: bool,
    subscriber_installed: bool,
}

impl TelemetryGuard {
    #[must_use]
    pub const fn compliance(&self) -> ComplianceProfile {
        self.compliance
    }

    #[must_use]
    pub fn projection(&self) -> &AllowlistProjection {
        &self.projection
    }

    #[must_use]
    pub const fn network_enabled(&self) -> bool {
        self.network_enabled
    }

    #[must_use]
    pub const fn subscriber_installed(&self) -> bool {
        self.subscriber_installed
    }
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: BTreeMap<String, String>,
}

impl FieldCollector {
    fn record_pair(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_pair(field, value.to_owned());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_pair(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_pair(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_pair(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.record_pair(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.record_pair(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_pair(field, value.to_string());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_pair(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_pair(field, format!("{value:?}"));
    }
}

/// `tracing_subscriber::Layer` writing projected, scrubbed JSON lines to stderr.
pub struct ProjectingStderrLayer<W = fn() -> std::io::Stderr> {
    projection: Arc<AllowlistProjection>,
    strict_projection: bool,
    writer: W,
}

impl ProjectingStderrLayer<fn() -> std::io::Stderr> {
    #[must_use]
    pub fn stderr(projection: Arc<AllowlistProjection>, strict_projection: bool) -> Self {
        Self {
            projection,
            strict_projection,
            writer: std::io::stderr,
        }
    }
}

impl<W> ProjectingStderrLayer<W> {
    fn format_event_line(&self, event: &Event<'_>) -> String {
        let scrubber = self.projection.scrubber();
        let meta = event.metadata();
        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let mut obj = Map::new();
        obj.insert("level".to_owned(), Value::String(meta.level().to_string()));
        let name = meta.name();
        let event_name = if name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
            name
        } else {
            "external"
        };
        obj.insert("event".to_owned(), Value::String(event_name.to_owned()));
        let target = match meta.target() {
            "oxi_auth.audit" | "oxi_auth.erasure" | "oxi_auth.keys" | "oxi_auth.lifecycle"
            | "oxi_auth.mail" | "oxi_auth.passwords" | "oxi_auth.phone" | "oxi_auth.readiness"
            | "oxi_auth.request" | "oxi_auth.security" | "oxi_auth.telemetry" => meta.target(),
            _ => "external",
        };
        obj.insert("target".to_owned(), Value::String(target.to_owned()));
        if let Some(msg) = collector.message {
            let value = if self.strict_projection || target == "external" {
                "[REDACTED_FREE_TEXT]".to_owned()
            } else {
                scrubber.scrub_text(&msg)
            };
            obj.insert("message".to_owned(), Value::String(value));
        }
        let mut fields_obj = Map::new();
        let mut dropped_fields: usize = 0;
        for (key, raw_val) in collector.fields {
            if let Some(valid) = self.projection.validate_field(&key, &raw_val) {
                fields_obj.insert(key, Value::String(valid));
            } else {
                dropped_fields += 1;
            }
        }
        obj.insert("fields".to_owned(), Value::Object(fields_obj));
        if self.strict_projection && dropped_fields > 0 {
            obj.insert(
                "dropped_fields".to_owned(),
                Value::Number(serde_json::Number::from(dropped_fields)),
            );
        }
        let mut line = Value::Object(obj).to_string();
        line.push('\n');
        line
    }
}

impl<S, W> TracingLayer<S> for ProjectingStderrLayer<W>
where
    S: Subscriber,
    W: for<'a> MakeWriter<'a> + 'static,
{
    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        let line = self.format_event_line(event);
        let mut out = self.writer.make_writer();
        let _ = out.write_all(line.as_bytes());
    }
}

/// Initializes structured zero-PII stderr telemetry via `tracing-subscriber` fail-closed.
pub fn init(config: &TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    let plan = config.validate()?;
    let projection = Arc::new(AllowlistProjection::new(Scrubber));
    let _ = install_aws_lc_provider()?;

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let stderr_layer = ProjectingStderrLayer::stderr(
        Arc::clone(&projection),
        plan.compliance.requires_strict_projection(),
    );
    let subscriber = tracing_subscriber::registry()
        .with(env_filter)
        .with(stderr_layer);
    subscriber.try_init().map_err(|_| {
        TelemetryError::Init("cannot install projecting tracing subscriber".to_owned())
    })?;

    Ok(TelemetryGuard {
        compliance: plan.compliance,
        projection,
        network_enabled: plan.network_enabled,
        subscriber_installed: true,
    })
}

/// Parsed, credential-free W3C `traceparent` components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContextHeaders {
    pub trace_id: String,
    pub span_id: String,
    pub request_id: String,
}

impl TraceContextHeaders {
    #[must_use]
    pub fn to_traceparent(&self) -> String {
        format!("00-{}-{}-01", self.trace_id, self.span_id)
    }
}

/// Parses a W3C `traceparent` header (`version-traceid-parentid-flags`).
#[must_use]
pub fn parse_traceparent_trace_id(header_value: &str) -> Option<String> {
    let parts: Vec<&str> = header_value.trim().split('-').collect();
    if parts.len() != 4 {
        return None;
    }
    let version = parts[0];
    if version.len() != 2 || !version.bytes().all(|b| b.is_ascii_hexdigit()) || version == "ff" {
        return None;
    }
    let trace_id = validate_trace_id(parts[1])?;
    let parent_id = parts[2];
    if parent_id.len() != 16
        || !parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        || parent_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    let flags = parts[3];
    if flags.len() != 2 || !flags.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trace_id)
}

/// Validates an incoming `x-request-id` header value.
#[must_use]
pub fn sanitize_request_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn generate_trace_id() -> String {
    format!("{:032x}", Uuid::new_v4().as_u128())
}

fn generate_span_id() -> String {
    let bytes = Uuid::new_v4().into_bytes();
    let val = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let non_zero = if val == 0 { 1 } else { val };
    format!("{non_zero:016x}")
}

/// Extracts normalized route template from Axum's [`MatchedPath`] (never raw `$uri`).
#[must_use]
pub fn extract_route_template<B>(req: &Request<B>) -> String {
    req.extensions()
        .get::<MatchedPath>()
        .and_then(|matched| validate_route_template(matched.as_str()))
        .unwrap_or_else(|| "/<unmatched>".to_owned())
}

/// Axum/Tower HTTP telemetry layer emitting W3C `traceparent` and `x-request-id` headers,
/// normalized route templates, status classes, and latency buckets with zero credentials.
#[derive(Debug, Clone)]
pub struct TelemetryHttpLayer {
    service_alias: Arc<str>,
}

impl TelemetryHttpLayer {
    #[must_use]
    pub fn new(service_alias: &str) -> Self {
        let safe_alias =
            validate_service_alias(service_alias).unwrap_or_else(|| "unknown-service".to_owned());
        Self {
            service_alias: Arc::from(safe_alias),
        }
    }
}

impl<S> Layer<S> for TelemetryHttpLayer {
    type Service = TelemetryHttpService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TelemetryHttpService {
            inner,
            service_alias: Arc::clone(&self.service_alias),
        }
    }
}

/// Tower service produced by [`TelemetryHttpLayer`].
#[derive(Debug, Clone)]
pub struct TelemetryHttpService<S> {
    inner: S,
    service_alias: Arc<str>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for TelemetryHttpService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let started = Instant::now();
        let service_alias = Arc::clone(&self.service_alias);
        let route_template = extract_route_template(&req);
        let method = ProjectedMethod::parse(req.method().as_str())
            .unwrap_or(ProjectedMethod::Other)
            .as_str();

        let trace_id = req
            .headers()
            .get(&TRACEPARENT_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_traceparent_trace_id)
            .unwrap_or_else(generate_trace_id);

        let request_id = req
            .headers()
            .get(&REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(sanitize_request_id)
            .unwrap_or_else(|| Uuid::now_v7().to_string());

        let ctx_headers = TraceContextHeaders {
            trace_id: trace_id.clone(),
            span_id: generate_span_id(),
            request_id: request_id.clone(),
        };
        req.extensions_mut().insert(ctx_headers.clone());

        let span = tracing::info_span!(
            "http.request",
            service_alias = service_alias.as_ref(),
            route_template = route_template.as_str(),
            method = method,
            trace_id = trace_id.as_str(),
            status_class = tracing::field::Empty,
            latency_bucket = tracing::field::Empty,
        );

        let fut = self.inner.call(req);
        let span_for_record = span.clone();

        let traced_future = async move {
            let result = fut.await;
            let latency_bucket = LatencyBucket::from_duration(started.elapsed()).as_str();
            match result {
                Ok(mut response) => {
                    let status_class =
                        StatusClass::from_http_status(response.status().as_u16()).as_str();
                    span_for_record.record("status_class", status_class);
                    span_for_record.record("latency_bucket", latency_bucket);

                    if let Ok(val) = HeaderValue::from_str(&ctx_headers.request_id) {
                        response.headers_mut().insert(REQUEST_ID_HEADER, val);
                    }
                    if let Ok(val) = HeaderValue::from_str(&ctx_headers.to_traceparent()) {
                        response.headers_mut().insert(TRACEPARENT_HEADER, val);
                    }

                    tracing::info!(
                        name: "http_request_completed",
                        target: "oxi_auth.telemetry",
                        service_alias = service_alias.as_ref(),
                        route_template = route_template.as_str(),
                        method = method,
                        status_class = status_class,
                        latency_bucket = latency_bucket,
                        trace_id = trace_id.as_str(),
                        "http request completed"
                    );
                    Ok(response)
                }
                Err(err) => {
                    span_for_record.record("status_class", StatusClass::Error.as_str());
                    span_for_record.record("latency_bucket", latency_bucket);
                    tracing::error!(
                        name: "request_failed",
                        target: "oxi_auth.request",
                        service_alias = service_alias.as_ref(),
                        route_template = route_template.as_str(),
                        method = method,
                        status_class = StatusClass::Error.as_str(),
                        latency_bucket = latency_bucket,
                        error_category = "internal",
                        trace_id = trace_id.as_str(),
                        "http request failed"
                    );
                    Err(err)
                }
            }
        }
        .instrument(span);

        Box::pin(traced_future)
    }
}
