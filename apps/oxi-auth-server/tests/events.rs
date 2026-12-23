//! Every event the module writes has a constant name, `docs/events.md` describes it,
//! its structured fields and messages obey the OTLP allowlist and zero-PII contract,
//! and every `error`/`warn` event matches `docs/operations.md` and the telemetry contract.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use oxi_auth_axum::telemetry::{
    AllowlistProjection, ComplianceProfile, ErrorCategory, StatusClass, TelemetryConfig,
    TelemetryPerimeter,
};

const APPROVED_TARGETS: &[&str] = &[
    "oxi_auth.audit",
    "oxi_auth.erasure",
    "oxi_auth.lifecycle",
    "oxi_auth.mail",
    "oxi_auth.passwords",
    "oxi_auth.phone",
    "oxi_auth.readiness",
    "oxi_auth.request",
    "oxi_auth.security",
    "oxi_auth.telemetry",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AlertLevel {
    Error,
    Warn,
}

impl AlertLevel {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            _ => None,
        }
    }
}
fn strict_projection() -> AllowlistProjection {
    TelemetryConfig::offline(
        "oxi-auth",
        ComplianceProfile::KzPdStrict,
        TelemetryPerimeter::LocalDefault,
    )
    .build_projection()
    .unwrap()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect_sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Library and server sources, without the tests.
fn sources() -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for group in ["crates", "apps"] {
        for package in std::fs::read_dir(root().join(group)).unwrap() {
            collect_sources(&package.unwrap().path().join("src"), &mut found);
        }
    }
    assert!(found.len() > 50, "only {} sources", found.len());
    found
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).unwrap();
            (path, text)
        })
        .collect()
}

fn rel_path(path: &Path) -> String {
    path.strip_prefix(root())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Extract balanced delimited content starting immediately after the opening delimiter.
fn extract_balanced(text: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 1usize;
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_line_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            // Skip char literal like `'"'` or `'('`, without mistaking lifetimes like `'a`.
            if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                i += 4;
                continue;
            }
            if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&text[..i]);
            }
        }
        i += 1;
    }
    None
}

/// Split macro arguments on top-level commas, respecting nested brackets, strings, and comments.
fn split_top_level_commas(args: &str) -> Vec<&str> {
    let bytes = args.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_line_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let piece = args[start..i].trim();
                if !piece.is_empty() {
                    parts.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = args[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("//") {
            s = rest.split_once('\n').map_or("", |(_, after)| after);
        } else {
            return s;
        }
    }
}

fn unquote_literal(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') {
        return None;
    }
    Some(inner)
}

/// Strictly audited non-strict diagnostic fields that carry zero PII/secrets and are stripped
/// automatically by `AllowlistProjection` under strict compliance profiles.
const AUDITED_LOCAL_FIELDS: &[(&str, &str)] = &[
    ("crates/oxi-auth-axum/src/background.rs", "dropped"),
    ("crates/oxi-auth-pg/src/refusals.rs", "skipped"),
    ("crates/oxi-auth-providers/src/mail/letters.rs", "count"),
    ("crates/oxi-auth-providers/src/mail/sender.rs", "kind"),
    ("crates/oxi-auth-providers/src/mail/sender.rs", "error"),
    ("crates/oxi-auth-providers/src/phone/fallback.rs", "purpose"),
    ("crates/oxi-auth-providers/src/phone/fallback.rs", "error"),
    (
        "crates/oxi-auth-providers/src/phone/fallback.rs",
        "voice_error",
    ),
    (
        "crates/oxi-auth-providers/src/phone/fallback.rs",
        "sms_error",
    ),
];

const FORBIDDEN_INTERPOLATIONS: &[&str] = &[
    "{email",
    "{phone",
    "{password",
    "{token",
    "{secret",
    "{url",
    "{uri",
    "{address",
    "{identifier",
    "{cookie",
    "{authorization",
    "{person_id",
    "{tenant_id",
    "{session_id",
    "{client_ip",
    "{telegram_id",
    "{otp",
    "{totp",
    "{pin",
    "{hash",
    "{seed",
    "{salt",
];

#[test]
fn no_event_is_written_without_a_name() {
    let mut events = 0;
    for (path, text) in sources() {
        // Imported macros would hide an event from this check.
        for line in text.lines().map(str::trim_start) {
            let imports_macro = line.starts_with("use tracing::")
                && ["error", "warn", "info", "debug", "trace", "event"]
                    .iter()
                    .any(|name| {
                        line.split(|c: char| !c.is_alphanumeric())
                            .any(|w| w == *name)
                    });
            assert!(!imports_macro, "{}: write `tracing::...!`", path.display());
        }
        for (at, _) in text.match_indices("tracing::") {
            let rest = &text[at + "tracing::".len()..];
            let Some((_, arguments)) = rest
                .split_once("!(")
                .filter(|(name, _)| name.chars().all(|c| c.is_ascii_lowercase() || c == '$'))
            else {
                continue;
            };
            events += 1;
            assert!(
                arguments.trim_start().starts_with("name: "),
                "{}: an event without a name: tracing::{}",
                path.display(),
                rest.chars().take(120).collect::<String>()
            );
        }
    }
    assert!(events > 10, "only {events} events found");
}

#[test]
fn every_name_is_described_and_every_description_is_used() {
    let is_name = |name: &str| {
        (3..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    };
    let projection = strict_projection();
    let scrubber = projection.scrubber();
    let mut used = BTreeSet::new();
    for (path, text) in sources() {
        if !text.contains("tracing::") {
            continue;
        }
        for (at, start) in text.match_indices("name: \"") {
            let name = text[at + start.len()..].split('"').next().unwrap();
            assert!(is_name(name), "{}: event name '{name}'", path.display());
            assert_eq!(
                scrubber.scrub_text(name),
                name,
                "{}: event name '{name}' tripped scrubber",
                path.display()
            );
            used.insert(name.to_owned());
        }
    }
    let docs = std::fs::read_to_string(root().join("docs/events.md")).unwrap();
    let described: Vec<String> = docs
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .map(str::to_owned)
        .collect();
    let unique: BTreeSet<String> = described.iter().cloned().collect();
    assert_eq!(described.len(), unique.len(), "described twice");
    assert_eq!(used, unique);
}

#[test]
fn no_tracing_instrument_without_skip_all() {
    for (path, text) in sources() {
        for (line_no, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if (trimmed.starts_with("#[tracing::instrument") || trimmed.starts_with("#[instrument"))
                && !trimmed.contains("skip_all")
            {
                panic!(
                    "{}:{}: tracing::instrument must specify skip_all so function arguments cannot leak PII/secrets",
                    rel_path(&path),
                    line_no + 1
                );
            }
        }
    }
}

#[test]
fn every_event_uses_safe_otlp_attributes_and_never_dumps_raw_debug_errors() {
    let strict_projection = strict_projection();
    let mut audited_events = 0usize;
    let mut validated_categories = 0usize;

    for (path, text) in sources() {
        let rel = rel_path(&path);
        for (at, _) in text.match_indices("tracing::") {
            let rest = &text[at + "tracing::".len()..];
            let Some((macro_name, after_open)) = rest
                .split_once("!(")
                .filter(|(name, _)| name.chars().all(|c| c.is_ascii_lowercase() || c == '$'))
            else {
                continue;
            };
            let args = extract_balanced(after_open, b'(', b')')
                .unwrap_or_else(|| panic!("{rel}: unbalanced parens in tracing::{macro_name}!"));
            audited_events += 1;

            let parts = split_top_level_commas(args);
            let mut in_message = false;
            for raw_part in parts {
                let part = strip_leading_comments(raw_part);
                if part.is_empty() {
                    continue;
                }
                if !in_message
                    && (part.starts_with('"') || part.starts_with("r\"") || part.starts_with("r#"))
                {
                    in_message = true;
                }
                if in_message {
                    assert!(
                        !part.contains(":?}") && !part.contains(":#?}"),
                        "{rel}: raw Debug interpolation forbidden in tracing::{macro_name}!: {part}"
                    );
                    let lower = part.to_ascii_lowercase();
                    for bad in FORBIDDEN_INTERPOLATIONS {
                        assert!(
                            !lower.contains(bad),
                            "{rel}: potential PII/secret interpolation '{bad}' in tracing::{macro_name}!: {part}"
                        );
                    }
                    continue;
                }

                // Skip metadata directives (`name: ...`, `target: ...`, `parent: ...`).
                if part.starts_with("name:")
                    || part.starts_with("target:")
                    || part.starts_with("parent:")
                {
                    continue;
                }

                let (key, value) = match part.split_once('=') {
                    Some((lhs, rhs)) => (lhs.trim(), Some(rhs.trim())),
                    None => (part.trim(), None),
                };
                assert!(
                    !key.starts_with('?'),
                    "{rel}: raw Debug shorthand field '{key}' forbidden in tracing::{macro_name}!"
                );
                if let Some(val) = value {
                    assert!(
                        !val.starts_with('?'),
                        "{rel}: raw Debug field value '{key} = {val}' forbidden in tracing::{macro_name}!"
                    );
                }

                let is_allowed_otlp = AllowlistProjection::is_allowed_field(key);
                let is_audited_local = AUDITED_LOCAL_FIELDS.contains(&(rel.as_str(), key));
                assert!(
                    is_allowed_otlp || is_audited_local,
                    "{rel}: unapproved tracing field '{key}' in tracing::{macro_name}! (must be in oxi_auth_axum::telemetry::ALLOWED_EVENT_FIELDS)"
                );

                if let Some(val) = value
                    && let Some(lit) = unquote_literal(val)
                {
                    match key {
                        "error_category" => {
                            assert!(
                                ErrorCategory::parse(lit).is_some()
                                    && strict_projection
                                        .validate_field("error_category", lit)
                                        .is_some(),
                                "{rel}: error_category = \"{lit}\" is rejected by oxi_auth_axum::telemetry::AllowlistProjection"
                            );
                            validated_categories += 1;
                        }
                        "status_class" => {
                            assert!(
                                StatusClass::parse(lit).is_some()
                                    && strict_projection
                                        .validate_field("status_class", lit)
                                        .is_some(),
                                "{rel}: status_class = \"{lit}\" is rejected by oxi_auth_axum::telemetry::AllowlistProjection"
                            );
                        }
                        "route_template" => {
                            assert!(
                                strict_projection
                                    .validate_field("route_template", lit)
                                    .is_some(),
                                "{rel}: route_template = \"{lit}\" is rejected by oxi_auth_axum::telemetry::AllowlistProjection"
                            );
                        }
                        _ => {}
                    }
                }
            }
        }

        // Also validate every macro-expanded error_category literal (`tell!(name: "...", "<cat>")`
        // and `failures! { name: "...", "<cat>"; }`).
        for (at, start) in text.match_indices("name: \"") {
            let after_name = &text[at + start.len()..];
            let Some((_, after_quote)) = after_name.split_once('"') else {
                continue;
            };
            let after_comma = after_quote.trim_start();
            let Some(rest) = after_comma.strip_prefix(',') else {
                continue;
            };
            let rest = rest.trim_start();
            if let Some(after_open) = rest.strip_prefix('"')
                && let Some((cat, _)) = after_open.split_once('"')
            {
                assert!(
                    ErrorCategory::parse(cat).is_some()
                        && strict_projection
                            .validate_field("error_category", cat)
                            .is_some(),
                    "{rel}: macro-expanded error_category \"{cat}\" is rejected by oxi_auth_axum::telemetry::AllowlistProjection"
                );
                validated_categories += 1;
            }
        }
    }

    assert!(audited_events >= 40, "only {audited_events} events audited");
    assert!(
        validated_categories >= 30,
        "only {validated_categories} error_category literals validated"
    );
}
fn strip_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_line_comment = false;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_string {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let next = text[i..].chars().next().unwrap();
                out.push(next);
                i += next.len_utf8();
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn validate_error_category(projection: &AllowlistProjection, path: &Path, cat: &str) {
    assert!(
        ErrorCategory::parse(cat).is_some()
            && projection.validate_field("error_category", cat).is_some(),
        "{}: error_category = \"{cat}\" is rejected by oxi_auth_axum::telemetry::ErrorCategory / AllowlistProjection",
        path.display()
    );
}

struct ExtractedAlertEvents {
    /// Every `error` and `warn` event emitted across all workspace source files with its level(s).
    alerts: BTreeMap<String, BTreeSet<AlertLevel>>,
    checked_calls: usize,
    validated_categories: usize,
}

fn extract_workspace_alert_events(projection: &AllowlistProjection) -> ExtractedAlertEvents {
    let mut alerts: BTreeMap<String, BTreeSet<AlertLevel>> = BTreeMap::new();
    let mut checked_calls = 0usize;
    let mut validated_categories = 0usize;

    for (path, raw_text) in sources() {
        let text = strip_comments(&raw_text);
        if !text.contains("tracing::") {
            continue;
        }

        // 1) Inspect every `tracing::<macro>!(...)` invocation in the file.
        for (at, _) in text.match_indices("tracing::") {
            let rest = &text[at + "tracing::".len()..];
            let Some((macro_name, after_open)) = rest
                .split_once("!(")
                .filter(|(name, _)| name.chars().all(|c| c.is_ascii_lowercase() || c == '$'))
            else {
                continue;
            };
            let args = extract_balanced(after_open, b'(', b')').unwrap_or_else(|| {
                panic!("{}: unbalanced tracing::{macro_name}!(", path.display())
            });
            let parts = split_top_level_commas(args);
            checked_calls += 1;

            // Every tracing event must carry an explicit approved `target: "oxi_auth.*"`.
            let target_lit = parts
                .iter()
                .find_map(|p| p.strip_prefix("target:").and_then(unquote_literal));
            let target = target_lit.unwrap_or_else(|| {
                panic!(
                    "{}: tracing::{macro_name}! must declare a literal `target: \"oxi_auth.<subsystem>\"`: {args}",
                    path.display()
                )
            });
            assert!(
                APPROVED_TARGETS.contains(&target),
                "{}: tracing::{macro_name}! uses unapproved target `{target}`",
                path.display()
            );

            let name_raw = parts
                .iter()
                .find_map(|p| p.strip_prefix("name:").map(str::trim))
                .unwrap_or_else(|| {
                    panic!(
                        "{}: tracing::{macro_name}! missing `name:` directive",
                        path.display()
                    )
                });
            let error_cat_rhs = parts.iter().find_map(|p| {
                let (k, v) = p.split_once('=')?;
                (k.trim() == "error_category").then_some(v.trim())
            });

            if macro_name == "event" {
                let is_alert = args.contains("Level::ERROR") || args.contains("Level::WARN");
                if is_alert {
                    let level = if args.contains("Level::ERROR") {
                        AlertLevel::Error
                    } else {
                        AlertLevel::Warn
                    };
                    let ev = unquote_literal(name_raw).unwrap_or_else(|| {
                        panic!(
                            "{}: tracing::event! alert must use a literal name: {args}",
                            path.display()
                        )
                    });
                    alerts.entry(ev.to_owned()).or_default().insert(level);
                    let cat_rhs = error_cat_rhs.unwrap_or_else(|| {
                        panic!(
                            "{}: tracing::event! alert `{ev}` must declare `error_category`",
                            path.display()
                        )
                    });
                    if let Some(cat) = unquote_literal(cat_rhs) {
                        validate_error_category(projection, &path, cat);
                        validated_categories += 1;
                    }
                }
                continue;
            }

            let is_alert_macro =
                matches!(macro_name, "error" | "warn") || macro_name.starts_with('$');
            if is_alert_macro {
                let cat_rhs = error_cat_rhs.unwrap_or_else(|| {
                    panic!(
                        "{}: tracing::{macro_name}! ({name_raw}) must declare `error_category`",
                        path.display()
                    )
                });
                if let Some(cat) = unquote_literal(cat_rhs) {
                    validate_error_category(projection, &path, cat);
                    validated_categories += 1;
                }
            } else if let Some(cat) = error_cat_rhs.and_then(unquote_literal) {
                validate_error_category(projection, &path, cat);
                validated_categories += 1;
            }

            if let Some(level) = AlertLevel::from_name(macro_name)
                && let Some(ev) = unquote_literal(name_raw)
            {
                alerts.entry(ev.to_owned()).or_default().insert(level);
            }
        }

        // 2) Resolve local `macro_rules!` wrappers around `tracing::*!` in this file.
        for (def_at, _) in text.match_indices("macro_rules!") {
            let after_kw = text[def_at + "macro_rules!".len()..].trim_start();
            let Some((macro_ident, after_name)) = after_kw.split_once('{') else {
                continue;
            };
            let macro_ident = macro_ident.trim();
            let Some(def_body) = extract_balanced(after_name, b'{', b'}') else {
                continue;
            };
            if !def_body.contains("tracing::") {
                continue;
            }
            let def_end_offset =
                (after_name.as_ptr() as usize - text.as_ptr() as usize) + def_body.len() + 1;
            let remainder = &text[def_end_offset..];
            let scope = match remainder.find("\nfn ").or_else(|| remainder.find("\npub ")) {
                Some(idx) => &remainder[..idx],
                None => remainder,
            };

            let fixed_level = if def_body.contains("tracing::error!(") {
                Some(AlertLevel::Error)
            } else if def_body.contains("tracing::warn!(") {
                Some(AlertLevel::Warn)
            } else {
                None
            };
            let call_needle = format!("{macro_ident}!");

            if def_body.contains("tracing::$level!(") {
                for (call_at, _) in scope.match_indices(&call_needle) {
                    let after_bang = scope[call_at + call_needle.len()..].trim_start();
                    let Some(inside) = after_bang
                        .strip_prefix('(')
                        .and_then(|s| extract_balanced(s, b'(', b')'))
                    else {
                        continue;
                    };
                    let parts = split_top_level_commas(inside);
                    if parts.len() == 2
                        && let Some(level) = AlertLevel::from_name(parts[0].trim())
                        && let Some(ev) = parts[1]
                            .trim()
                            .strip_prefix("name:")
                            .and_then(unquote_literal)
                    {
                        alerts.entry(ev.to_owned()).or_default().insert(level);
                    }
                }
                for (notice_at, _) in text.match_indices("(Notice::") {
                    let after_paren = &text[notice_at + 1..];
                    if let Some(tuple) = extract_balanced(after_paren, b'(', b')') {
                        let fields = split_top_level_commas(tuple);
                        if fields.len() >= 2
                            && let Some(cat) = unquote_literal(fields[1])
                        {
                            validate_error_category(projection, &path, cat);
                            validated_categories += 1;
                        }
                    }
                }
            } else if let Some(level) = fixed_level {
                for (call_at, _) in scope.match_indices(&call_needle) {
                    let after_bang = scope[call_at + call_needle.len()..].trim_start();
                    let inside = if let Some(rest) = after_bang.strip_prefix('{') {
                        extract_balanced(rest, b'{', b'}')
                    } else if let Some(rest) = after_bang.strip_prefix('(') {
                        extract_balanced(rest, b'(', b')')
                    } else {
                        None
                    };
                    let Some(inside) = inside else {
                        continue;
                    };
                    for entry in inside.split(';') {
                        let entry = entry.trim();
                        if entry.is_empty() {
                            continue;
                        }
                        let parts = split_top_level_commas(entry);
                        if parts.len() >= 2
                            && let Some(ev) = parts[0]
                                .trim()
                                .strip_prefix("name:")
                                .and_then(unquote_literal)
                            && let Some(cat) = unquote_literal(parts[1])
                        {
                            alerts.entry(ev.to_owned()).or_default().insert(level);
                            validate_error_category(projection, &path, cat);
                            validated_categories += 1;
                        }
                    }
                }
            }
        }
    }

    ExtractedAlertEvents {
        alerts,
        checked_calls,
        validated_categories,
    }
}

fn parse_events_doc() -> BTreeSet<String> {
    let doc = std::fs::read_to_string(root().join("docs/events.md")).unwrap();
    assert!(
        !doc.contains('\u{2014}') && !doc.contains('\u{2013}'),
        "docs/events.md must not contain em-dashes or en-dashes"
    );
    let described: Vec<String> = doc
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split('`').next())
        .map(str::to_owned)
        .collect();
    let unique: BTreeSet<String> = described.iter().cloned().collect();
    assert_eq!(
        described.len(),
        unique.len(),
        "duplicate event in docs/events.md"
    );
    unique
}

fn parse_operations_runbook_events() -> BTreeMap<String, BTreeSet<AlertLevel>> {
    let doc = std::fs::read_to_string(root().join("docs/operations.md")).unwrap();
    assert!(
        !doc.contains('\u{2014}') && !doc.contains('\u{2013}'),
        "docs/operations.md must not contain em-dashes or en-dashes"
    );
    let (_, section_4) = doc
        .split_once("\n## 4. ")
        .expect("docs/operations.md must contain section `## 4. `");

    let mut runbook: BTreeMap<String, BTreeSet<AlertLevel>> = BTreeMap::new();
    for line in section_4.lines() {
        let Some(after_pipe) = line.strip_prefix("| `") else {
            continue;
        };
        let cols: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        assert!(
            cols.len() == 4,
            "docs/operations.md section 4 row must have 4 columns (name, level, urgency, action): {line}"
        );
        let name = after_pipe
            .split('`')
            .next()
            .expect("closing backtick for event name")
            .to_owned();
        let mut levels = BTreeSet::new();
        for token in cols[1].split('/') {
            let trimmed = token.trim().trim_matches('`');
            let level = AlertLevel::from_name(trimmed).unwrap_or_else(|| {
                panic!(
                    "docs/operations.md: invalid level `{trimmed}` for event `{name}` in row: {line}"
                )
            });
            levels.insert(level);
        }
        assert!(
            !levels.is_empty(),
            "docs/operations.md: empty level column for `{name}`"
        );
        assert!(
            !cols[2].is_empty() && !cols[3].is_empty(),
            "docs/operations.md: urgency and operator reaction must be non-empty for `{name}`"
        );
        assert!(
            runbook.insert(name.clone(), levels).is_none(),
            "docs/operations.md: event `{name}` is listed more than once in section 4"
        );
    }
    runbook
}

#[test]
fn every_error_and_warn_event_has_valid_target_and_error_category() {
    let projection = strict_projection();
    let extracted = extract_workspace_alert_events(&projection);
    assert!(
        extracted.checked_calls >= 35,
        "only {} tracing calls checked",
        extracted.checked_calls
    );
    assert!(
        extracted.validated_categories >= 40,
        "only {} error_category values validated",
        extracted.validated_categories
    );
    assert!(
        extracted.alerts.len() >= 60,
        "only {} error/warn events extracted",
        extracted.alerts.len()
    );
}

#[test]
fn every_error_and_warn_event_matches_docs_events_and_operations_runbook() {
    let projection = strict_projection();
    let extracted = extract_workspace_alert_events(&projection);
    let events_doc = parse_events_doc();
    let runbook = parse_operations_runbook_events();

    for (name, levels) in &extracted.alerts {
        assert!(
            events_doc.contains(name),
            "error/warn event `{name}` ({levels:?}) is missing from docs/events.md"
        );
        let runbook_levels = runbook.get(name).unwrap_or_else(|| {
            panic!("error/warn event `{name}` ({levels:?}) is missing from docs/operations.md section 4")
        });
        assert_eq!(
            runbook_levels, levels,
            "docs/operations.md level mismatch for `{name}`: code={levels:?}, runbook={runbook_levels:?}"
        );
    }

    for (name, levels) in &runbook {
        assert!(
            events_doc.contains(name),
            "docs/operations.md lists event `{name}` ({levels:?}) that is absent from docs/events.md"
        );
        assert!(
            extracted.alerts.contains_key(name),
            "docs/operations.md lists stale or non-error/warn event `{name}` ({levels:?}) not emitted by code"
        );
    }
}
