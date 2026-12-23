//! Automated verification of `docs/threat-model.md`, `docs/versioning.md`, and memory-zeroization
//! invariants so no documented threat can drift away from real automated tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const REQUIRED_PERIMETER_SECTIONS: usize = 7;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ThreatRow {
    section: usize,
    verifiers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TestKind {
    Live,
    Ignored,
    CfgGated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    OuterAttr(String),
    InnerAttr(String),
    Ident(String),
    Literal,
    OpenBrace,
    CloseBrace,
    OpenParen,
    CloseParen,
    Semi,
    Other(char),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Mod { cfg_gated: bool },
    Other,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Strip Rust `//` line comments and nested `/* ... */` block comments while keeping string,
/// raw-string, and char literals intact and preserving line breaks.
fn strip_rust_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut prev_is_ident = false;

    while i < bytes.len() {
        if block_depth > 0 {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if bytes[i] == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                let ch = source[i..].chars().next().unwrap_or(' ');
                out.push(' ');
                i += ch.len_utf8();
            }
            prev_is_ident = false;
            continue;
        }

        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            out.push_str("  ");
            while i < bytes.len() && bytes[i] != b'\n' {
                let ch = source[i..].chars().next().unwrap_or(' ');
                out.push(' ');
                i += ch.len_utf8();
            }
            prev_is_ident = false;
            continue;
        }

        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            prev_is_ident = false;
            continue;
        }

        if !prev_is_ident && let Some(end) = match_raw_string(source, i) {
            out.push_str(&source[i..end]);
            i = end;
            prev_is_ident = false;
            continue;
        }

        if bytes[i] == b'"'
            || (!prev_is_ident
                && matches!(bytes[i], b'b' | b'c')
                && bytes.get(i + 1) == Some(&b'"'))
        {
            let start = i;
            if bytes[i] != b'"' {
                i += 1;
            }
            i = consume_quoted_string(source, i);
            out.push_str(&source[start..i]);
            prev_is_ident = false;
            continue;
        }

        if bytes[i] == b'\''
            || (!prev_is_ident && bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'\''))
        {
            let quote_idx = if bytes[i] == b'\'' { i } else { i + 1 };
            if let Some(end) = match_char_literal(source, quote_idx) {
                out.push_str(&source[i..end]);
                i = end;
                prev_is_ident = false;
                continue;
            }
        }

        let ch = source[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        prev_is_ident = is_ident_continue(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_raw_string(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = start;
    if matches!(bytes.get(cursor), Some(b'b' | b'c')) && bytes.get(cursor + 1) == Some(&b'r') {
        cursor += 2;
    } else if bytes.get(cursor) == Some(&b'r') {
        cursor += 1;
    } else {
        return None;
    }
    let hash_start = cursor;
    while bytes.get(cursor) == Some(&b'#') {
        cursor += 1;
    }
    let hashes = cursor - hash_start;
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() {
        if bytes[cursor] == b'"' {
            let close_start = cursor + 1;
            let mut matched = 0usize;
            while matched < hashes && bytes.get(close_start + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(close_start + hashes);
            }
        }
        let ch = source[cursor..].chars().next().unwrap_or(' ');
        cursor += ch.len_utf8();
    }
    Some(bytes.len())
}

fn consume_quoted_string(source: &str, quote_start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut i = quote_start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                let ch = source[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
            }
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    bytes.len()
}

fn match_char_literal(source: &str, quote_start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let next = quote_start + 1;
    if next >= bytes.len() {
        return None;
    }
    if bytes[next] == b'\\' {
        let mut cursor = next + 1;
        if cursor >= bytes.len() {
            return None;
        }
        let escaped = source[cursor..].chars().next()?;
        cursor += escaped.len_utf8();
        let mut limit = 16usize;
        while cursor < bytes.len() && limit > 0 {
            if bytes[cursor] == b'\'' {
                return Some(cursor + 1);
            }
            if bytes[cursor] == b'\n' {
                return None;
            }
            let ch = source[cursor..].chars().next()?;
            cursor += ch.len_utf8();
            limit -= 1;
        }
        return None;
    }
    if bytes[next] == b'\'' || bytes[next] == b'\n' {
        return None;
    }
    let ch = source[next..].chars().next()?;
    let close = next + ch.len_utf8();
    if bytes.get(close) == Some(&b'\'') {
        Some(close + 1)
    } else {
        None
    }
}

fn consume_bracketed(source: &str, open_bracket: usize) -> (String, usize) {
    let bytes = source.as_bytes();
    let mut i = open_bracket + 1;
    let content_start = i;
    let mut depth = 1usize;
    let mut prev_is_ident = false;

    while i < bytes.len() && depth > 0 {
        if !prev_is_ident && let Some(end) = match_raw_string(source, i) {
            i = end;
            prev_is_ident = false;
            continue;
        }
        if bytes[i] == b'"'
            || (!prev_is_ident
                && matches!(bytes[i], b'b' | b'c')
                && bytes.get(i + 1) == Some(&b'"'))
        {
            let q = if bytes[i] == b'"' { i } else { i + 1 };
            i = consume_quoted_string(source, q);
            prev_is_ident = false;
            continue;
        }
        if bytes[i] == b'\''
            || (!prev_is_ident && bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'\''))
        {
            let q = if bytes[i] == b'\'' { i } else { i + 1 };
            if let Some(end) = match_char_literal(source, q) {
                i = end;
                prev_is_ident = false;
                continue;
            }
        }
        match bytes[i] {
            b'[' => {
                depth += 1;
                i += 1;
                prev_is_ident = false;
            }
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return (source[content_start..i].trim().to_owned(), i + 1);
                }
                i += 1;
                prev_is_ident = false;
            }
            _ => {
                let ch = source[i..].chars().next().unwrap_or(' ');
                prev_is_ident = is_ident_continue(ch);
                i += ch.len_utf8();
            }
        }
    }

    (source[content_start..].trim().to_owned(), bytes.len())
}

fn tokenize_rust(source: &str) -> Vec<Token> {
    let clean = strip_rust_comments(source);
    let bytes = clean.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = clean[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'#' {
            let mut j = i + 1;
            let mut inner_attr = false;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'!') {
                inner_attr = true;
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            if bytes.get(j) == Some(&b'[') {
                let (content, next_i) = consume_bracketed(&clean, j);
                tokens.push(if inner_attr {
                    Token::InnerAttr(content)
                } else {
                    Token::OuterAttr(content)
                });
                i = next_i;
                continue;
            }
            tokens.push(Token::Other('#'));
            i += 1;
            continue;
        }

        if let Some(end) = match_raw_string(&clean, i) {
            tokens.push(Token::Literal);
            i = end;
            continue;
        }

        if bytes[i] == b'"' || (matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'"'))
        {
            let q = if bytes[i] == b'"' { i } else { i + 1 };
            i = consume_quoted_string(&clean, q);
            tokens.push(Token::Literal);
            continue;
        }

        if bytes[i] == b'\'' || (bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'\'')) {
            let q = if bytes[i] == b'\'' { i } else { i + 1 };
            if let Some(end) = match_char_literal(&clean, q) {
                tokens.push(Token::Literal);
                i = end;
                continue;
            }
        }

        if is_ident_start(ch) {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let next = clean[i..].chars().next().unwrap_or(' ');
                if !is_ident_continue(next) {
                    break;
                }
                i += next.len_utf8();
            }
            tokens.push(Token::Ident(clean[start..i].to_owned()));
            continue;
        }

        let tok = match ch {
            '{' => Token::OpenBrace,
            '}' => Token::CloseBrace,
            '(' => Token::OpenParen,
            ')' => Token::CloseParen,
            ';' => Token::Semi,
            other => Token::Other(other),
        };
        tokens.push(tok);
        i += ch.len_utf8();
    }

    tokens
}

fn attr_head(attr: &str) -> String {
    let prefix = attr.split(['(', '=']).next().unwrap_or(attr);
    prefix.chars().filter(|c| !c.is_whitespace()).collect()
}

fn attr_paren_body(attr: &str) -> Option<&str> {
    let open = attr.find('(')?;
    let close = attr.rfind(')')?;
    (close > open).then(|| &attr[open + 1..close])
}

fn is_test_attribute(attr: &str) -> bool {
    matches!(
        attr_head(attr).as_str(),
        "test" | "tokio::test" | "core::prelude::v1::test" | "std::prelude::v1::test"
    )
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            i = consume_quoted_string(text, i);
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b',' if paren == 0 && bracket == 0 && brace == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn is_ignore_attribute(attr: &str) -> bool {
    let head = attr_head(attr);
    if head == "ignore" {
        return true;
    }
    if head == "cfg_attr"
        && let Some(body) = attr_paren_body(attr)
    {
        return split_top_level_commas(body)
            .into_iter()
            .skip(1)
            .any(|nested| attr_head(nested) == "ignore");
    }
    false
}

fn is_non_test_cfg_attribute(attr: &str) -> bool {
    let head = attr_head(attr);
    if head == "cfg" {
        let Some(body) = attr_paren_body(attr) else {
            return true;
        };
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        return compact != "test";
    }
    head == "cfg_attr"
}

fn skip_item_qualifiers(tokens: &[Token], mut idx: usize) -> usize {
    if matches!(tokens.get(idx), Some(Token::Ident(id)) if id == "pub") {
        idx += 1;
        if matches!(tokens.get(idx), Some(Token::OpenParen)) {
            let mut depth = 1usize;
            idx += 1;
            while idx < tokens.len() && depth > 0 {
                match tokens[idx] {
                    Token::OpenParen => depth += 1,
                    Token::CloseParen => depth -= 1,
                    _ => {}
                }
                idx += 1;
            }
        }
    }
    while let Some(Token::Ident(kw)) = tokens.get(idx) {
        match kw.as_str() {
            "default" | "const" | "async" => idx += 1,
            "extern" => {
                idx += 1;
                if matches!(tokens.get(idx), Some(Token::Literal)) {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    idx
}

/// Extract all `#[test]` / `#[tokio::test]` functions in a Rust source file together with every
/// occurrence's status (`Live`, `Ignored`, or `CfgGated`), ignoring commented-out code and tracking
/// module-level and function-level `#[cfg(...)]` and `#[ignore]` attributes.
fn extract_test_functions(source: &str) -> BTreeMap<String, Vec<TestKind>> {
    let tokens = tokenize_rust(source);
    let mut found: BTreeMap<String, Vec<TestKind>> = BTreeMap::new();
    let mut scopes = vec![ScopeKind::Mod { cfg_gated: false }];
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        let current_mod_cfg = match scopes.last().copied() {
            Some(ScopeKind::Mod { cfg_gated }) => Some(cfg_gated),
            _ => None,
        };

        match &tokens[i] {
            Token::InnerAttr(attr) => {
                if let Some(ScopeKind::Mod { cfg_gated }) = scopes.last_mut()
                    && is_non_test_cfg_attribute(attr)
                {
                    *cfg_gated = true;
                }
                i += 1;
            }
            Token::OuterAttr(attr) => {
                if current_mod_cfg.is_some() {
                    pending_attrs.push(attr.clone());
                }
                i += 1;
            }
            Token::OpenBrace => {
                scopes.push(ScopeKind::Other);
                pending_attrs.clear();
                i += 1;
            }
            Token::CloseBrace => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
                pending_attrs.clear();
                i += 1;
            }
            Token::Semi => {
                pending_attrs.clear();
                i += 1;
            }
            _ => {
                let Some(enclosing_cfg_gated) = current_mod_cfg else {
                    i += 1;
                    continue;
                };

                let after_qual = skip_item_qualifiers(&tokens, i);
                if let Some(Token::Ident(item_kw)) = tokens.get(after_qual) {
                    if item_kw == "fn"
                        && let Some(Token::Ident(fn_name)) = tokens.get(after_qual + 1)
                    {
                        if pending_attrs.iter().any(|attr| is_test_attribute(attr)) {
                            let kind = if pending_attrs.iter().any(|attr| is_ignore_attribute(attr))
                            {
                                TestKind::Ignored
                            } else if enclosing_cfg_gated
                                || pending_attrs
                                    .iter()
                                    .any(|attr| is_non_test_cfg_attribute(attr))
                            {
                                TestKind::CfgGated
                            } else {
                                TestKind::Live
                            };
                            found.entry(fn_name.clone()).or_default().push(kind);
                        }
                        pending_attrs.clear();
                        i = after_qual + 2;
                        continue;
                    }

                    if item_kw == "mod"
                        && let Some(Token::Ident(_)) = tokens.get(after_qual + 1)
                    {
                        if matches!(tokens.get(after_qual + 2), Some(Token::OpenBrace)) {
                            let mod_cfg_gated = enclosing_cfg_gated
                                || pending_attrs
                                    .iter()
                                    .any(|attr| is_non_test_cfg_attribute(attr));
                            scopes.push(ScopeKind::Mod {
                                cfg_gated: mod_cfg_gated,
                            });
                            pending_attrs.clear();
                            i = after_qual + 3;
                            continue;
                        }
                        pending_attrs.clear();
                        i = after_qual + 2;
                        continue;
                    }
                }

                pending_attrs.clear();
                i += 1;
            }
        }
    }

    found
}

/// Collect exact trait names listed in `#[derive(...)]` outer attributes attached directly above
/// `struct <struct_name>`.
fn struct_derives(source: &str, struct_name: &str) -> Result<BTreeSet<String>, String> {
    let tokens = tokenize_rust(source);
    let mut scopes = vec![ScopeKind::Mod { cfg_gated: false }];
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        let in_mod = matches!(scopes.last(), Some(ScopeKind::Mod { .. }));
        match &tokens[i] {
            Token::OuterAttr(attr) => {
                if in_mod {
                    pending_attrs.push(attr.clone());
                }
                i += 1;
            }
            Token::InnerAttr(_) => {
                i += 1;
            }
            Token::OpenBrace => {
                scopes.push(ScopeKind::Other);
                pending_attrs.clear();
                i += 1;
            }
            Token::CloseBrace => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
                pending_attrs.clear();
                i += 1;
            }
            Token::Semi => {
                pending_attrs.clear();
                i += 1;
            }
            _ => {
                if !in_mod {
                    i += 1;
                    continue;
                }
                let after_qual = skip_item_qualifiers(&tokens, i);
                if let Some(Token::Ident(item_kw)) = tokens.get(after_qual) {
                    if item_kw == "struct"
                        && let Some(Token::Ident(name)) = tokens.get(after_qual + 1)
                        && name == struct_name
                    {
                        let mut derives = BTreeSet::new();
                        for attr in &pending_attrs {
                            if attr_head(attr) == "derive"
                                && let Some(body) = attr_paren_body(attr)
                            {
                                for item in split_top_level_commas(body) {
                                    let compact: String =
                                        item.chars().filter(|c| !c.is_whitespace()).collect();
                                    if !compact.is_empty() {
                                        derives.insert(compact);
                                    }
                                }
                            }
                        }
                        return Ok(derives);
                    }
                    if item_kw == "mod"
                        && matches!(tokens.get(after_qual + 1), Some(Token::Ident(_)))
                        && matches!(tokens.get(after_qual + 2), Some(Token::OpenBrace))
                    {
                        scopes.push(ScopeKind::Mod { cfg_gated: false });
                        pending_attrs.clear();
                        i = after_qual + 3;
                        continue;
                    }
                }
                pending_attrs.clear();
                i += 1;
            }
        }
    }

    Err(format!("missing `struct {struct_name}`"))
}

fn has_derive_trait(derives: &BTreeSet<String>, trait_name: &str) -> bool {
    derives
        .iter()
        .any(|item| item == trait_name || item.rsplit("::").next() == Some(trait_name))
}

fn assert_struct_derives_zeroize_and_on_drop(
    source: &str,
    file_label: &str,
    struct_name: &str,
) -> Result<(), String> {
    let derives =
        struct_derives(source, struct_name).map_err(|err| format!("{file_label}: {err}"))?;
    if !has_derive_trait(&derives, "Zeroize") || !has_derive_trait(&derives, "ZeroizeOnDrop") {
        return Err(format!(
            "`struct {struct_name}` in {file_label} must derive separate `Zeroize` and `ZeroizeOnDrop` tokens directly on the struct (found derives: {derives:?})"
        ));
    }
    Ok(())
}

fn is_markdown_separator_row(cols: &[&str]) -> bool {
    !cols.is_empty()
        && cols.iter().all(|col| {
            !col.is_empty() && col.contains('-') && col.chars().all(|c| c == '-' || c == ':')
        })
}

fn parse_verifier_refs(cell: &str, id: &str) -> Result<Vec<(String, String)>, String> {
    let mut refs = Vec::new();
    let mut rest = cell.trim();
    if rest.is_empty() {
        return Err(format!("{id}: Verified by column is empty"));
    }

    while let Some((_, after_open)) = rest.split_once('`') {
        let Some((token, after_close)) = after_open.split_once('`') else {
            return Err(format!("{id}: unclosed backtick in Verified by: {cell}"));
        };
        let Some((path, fn_name)) = token.split_once("::") else {
            return Err(format!(
                "{id}: Verified by entry `{token}` must use `<repo-path.rs>::<test_fn_name>`"
            ));
        };
        if !path.ends_with(".rs") || path.starts_with('/') || path.contains("..") {
            return Err(format!(
                "{id}: invalid repository-relative Rust file path `{path}`"
            ));
        }
        if fn_name.is_empty()
            || !fn_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!(
                "{id}: invalid test function identifier `{fn_name}` in `{token}`"
            ));
        }
        refs.push((path.to_owned(), fn_name.to_owned()));
        rest = after_close;
    }

    if refs.is_empty() {
        return Err(format!(
            "{id}: Verified by column must list at least one backticked `<path.rs>::<fn_name>` reference: {cell}"
        ));
    }
    Ok(refs)
}

fn validate_threat_model_markdown(
    markdown: &str,
    repo_root: &Path,
) -> Result<Vec<ThreatRow>, String> {
    if markdown.contains('\u{2014}') || markdown.contains('\u{2013}') {
        return Err("docs/threat-model.md must not contain em-dashes or en-dashes".to_owned());
    }

    let mut current_section: Option<usize> = None;
    let mut seen_sections = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut rows = Vec::new();
    let mut cached_file_tests: BTreeMap<String, BTreeMap<String, Vec<TestKind>>> = BTreeMap::new();

    for (line_idx, raw_line) in markdown.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if let Some(heading) = line.strip_prefix("## ") {
            if let Some((num_str, _)) = heading.split_once(". ")
                && let Ok(num) = num_str.parse::<usize>()
            {
                current_section = Some(num);
                seen_sections.insert(num);
            }
            continue;
        }
        if !line.starts_with('|') {
            continue;
        }
        let inner = line
            .strip_prefix('|')
            .and_then(|s| s.strip_suffix('|'))
            .ok_or_else(|| format!("line {line_no}: malformed markdown table row: {line}"))?;
        let cols: Vec<&str> = inner.split('|').map(str::trim).collect();
        if cols.len() != 4 {
            return Err(format!(
                "line {line_no}: expected 4 columns (ID | Threat | Security control | Verified by), got {}: {line}",
                cols.len()
            ));
        }
        if cols == ["ID", "Threat", "Security control", "Verified by"]
            || is_markdown_separator_row(&cols)
        {
            continue;
        }
        let section = current_section.ok_or_else(|| {
            format!(
                "line {line_no}: threat row `{}` appears outside a numbered perimeter section",
                cols[0]
            )
        })?;
        let expected_prefix = format!("TM-{section}.");
        if !cols[0].starts_with(&expected_prefix) {
            return Err(format!(
                "line {line_no}: threat ID `{}` does not match section prefix `{expected_prefix}`",
                cols[0]
            ));
        }
        if !seen_ids.insert(cols[0].to_owned()) {
            return Err(format!("line {line_no}: duplicate threat ID `{}`", cols[0]));
        }
        if cols[1].is_empty() || cols[2].is_empty() {
            return Err(format!(
                "line {line_no}: threat `{}` must have non-empty Threat and Security control columns",
                cols[0]
            ));
        }
        let verifiers = parse_verifier_refs(cols[3], cols[0])?;

        for (rel_path, fn_name) in &verifiers {
            let tests = match cached_file_tests.entry(rel_path.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let full_path = repo_root.join(rel_path);
                    let source = std::fs::read_to_string(&full_path).map_err(|err| {
                        format!(
                            "line {line_no}: threat `{}` cites missing file `{rel_path}` ({err})",
                            cols[0]
                        )
                    })?;
                    entry.insert(extract_test_functions(&source))
                }
            };

            let Some(occurrences) = tests.get(fn_name) else {
                return Err(format!(
                    "line {line_no}: threat `{}` cites `{rel_path}::{fn_name}`, but no #[test]/#[tokio::test] fn `{fn_name}` exists in `{rel_path}`",
                    cols[0]
                ));
            };
            if occurrences.len() > 1 {
                return Err(format!(
                    "line {line_no}: threat `{}` cites ambiguous duplicate test fn `{rel_path}::{fn_name}` ({} definitions)",
                    cols[0],
                    occurrences.len()
                ));
            }
            match occurrences[0] {
                TestKind::Live => {}
                TestKind::Ignored => {
                    return Err(format!(
                        "line {line_no}: threat `{}` cites `{rel_path}::{fn_name}`, which is marked #[ignore] and does not count as live CI coverage",
                        cols[0]
                    ));
                }
                TestKind::CfgGated => {
                    return Err(format!(
                        "line {line_no}: threat `{}` cites `{rel_path}::{fn_name}`, which is gated by #[cfg(...)] and does not count as unconditional CI coverage",
                        cols[0]
                    ));
                }
            }
        }

        rows.push(ThreatRow { section, verifiers });
    }

    for expected in 1..=REQUIRED_PERIMETER_SECTIONS {
        if !seen_sections.contains(&expected) {
            return Err(format!(
                "docs/threat-model.md is missing perimeter section `## {expected}. `"
            ));
        }
        let count = rows.iter().filter(|row| row.section == expected).count();
        if count == 0 {
            return Err(format!(
                "docs/threat-model.md perimeter section {expected} has zero threat rows"
            ));
        }
    }

    Ok(rows)
}

#[test]
fn every_threat_in_threat_model_is_verified_by_existing_tests() {
    let repo = root();
    let doc = std::fs::read_to_string(repo.join("docs/threat-model.md"))
        .expect("read docs/threat-model.md");
    let rows = validate_threat_model_markdown(&doc, &repo)
        .unwrap_or_else(|err| panic!("docs/threat-model.md verification failed: {err}"));

    assert!(
        rows.len() >= 58,
        "expected comprehensive threat map (>= 58 threats across 7 perimeters), got {}",
        rows.len()
    );

    let total_refs: usize = rows.iter().map(|row| row.verifiers.len()).sum();
    let unique_refs: BTreeSet<(&str, &str)> = rows
        .iter()
        .flat_map(|row| {
            row.verifiers
                .iter()
                .map(|(path, name)| (path.as_str(), name.as_str()))
        })
        .collect();
    assert!(
        total_refs >= rows.len() && unique_refs.len() >= 115,
        "expected broad distinct test coverage (>= 115 unique tests), got {total_refs} total / {} unique across {} threats",
        unique_refs.len(),
        rows.len()
    );
}

#[test]
fn threat_model_validator_rejects_empty_verifiers_missing_files_and_non_test_helpers() {
    let repo = root();

    let empty_verifier = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control |  |
";
    let err = validate_threat_model_markdown(empty_verifier, &repo).unwrap_err();
    assert!(err.contains("empty"), "unexpected error: {err}");

    let empty_table_row = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| | | | |
";
    let err = validate_threat_model_markdown(empty_table_row, &repo).unwrap_err();
    assert!(
        err.contains("does not match section prefix"),
        "empty pipe row must be rejected, got: {err}"
    );

    let broken_separator = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | | --- | --- |
| TM-1.01 | Example | Control | `apps/oxi-auth-server/tests/threat_model.rs::versioning_doc_and_cross_links_satisfy_contract` |
";
    let err = validate_threat_model_markdown(broken_separator, &repo).unwrap_err();
    assert!(
        err.contains("does not match section prefix"),
        "separator row missing hyphens in a column must be rejected, got: {err}"
    );

    let colon_only_separator = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| ::: | ::: | ::: | ::: |
| TM-1.01 | Example | Control | `apps/oxi-auth-server/tests/threat_model.rs::versioning_doc_and_cross_links_satisfy_contract` |
";
    let err = validate_threat_model_markdown(colon_only_separator, &repo).unwrap_err();
    assert!(
        err.contains("does not match section prefix"),
        "separator row without hyphens must be rejected, got: {err}"
    );

    let missing_file = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `crates/oxi-auth-core/tests/does_not_exist.rs::ghost_test` |
";
    let err = validate_threat_model_markdown(missing_file, &repo).unwrap_err();
    assert!(err.contains("missing file"), "unexpected error: {err}");

    let missing_fn = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `crates/oxi-auth-core/tests/debug.rs::deleted_test_fn` |
";
    let err = validate_threat_model_markdown(missing_fn, &repo).unwrap_err();
    assert!(
        err.contains("no #[test]/#[tokio::test] fn `deleted_test_fn`"),
        "unexpected error: {err}"
    );

    // Helper function without #[test] / #[tokio::test] must be rejected even though `fn root()` exists.
    let helper_fn = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `apps/oxi-auth-server/tests/threat_model.rs::root` |
";
    let err = validate_threat_model_markdown(helper_fn, &repo).unwrap_err();
    assert!(
        err.contains("no #[test]/#[tokio::test] fn `root`"),
        "unexpected error: {err}"
    );

    // Ignored tests must NOT count as live CI coverage.
    let ignored_ref = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `crates/oxi-auth-pg/tests/database/scale.rs::generic_plans_at_200k_people_have_no_table_scans_or_cross_tenant_reads` |
";
    let err = validate_threat_model_markdown(ignored_ref, &repo).unwrap_err();
    assert!(
        err.contains("#[ignore]"),
        "ignored test must be rejected, got: {err}"
    );
}

#[test]
fn rust_test_extractor_tracks_ignore_cfg_nested_comments_and_duplicates() {
    let sample = r##"
/*
#[test]
fn single_block_commented() {}
*/

/* outer comment
   /* nested comment */
   #[tokio::test]
   async fn nested_block_commented() {}
*/

// #[test]
// fn line_commented() {}

#[test]
#[ignore]
fn ignored_plain() {}

#[ignore = "slow benchmark"]
#[tokio::test]
async fn ignored_before_attr() {}

#[test]
#[cfg_attr(not(feature = "slow"), ignore)]
fn ignored_via_cfg_attr() {}

#[cfg(feature = "extra")]
#[test]
fn cfg_gated_feature() {}

#[test]
#[cfg(windows)]
fn cfg_gated_after_test() {}

#[cfg(feature = "gated_mod")]
mod gated_module {
    #[test]
    fn inside_gated_module() {}
}

#[cfg(test)]
mod unit_tests {
    #[test]
    fn live_unit_test() {
        let decoy = "#[test]\nfn inside_string_literal() {}";
        let _ = decoy;
    }
}

mod dup_a {
    #[test]
    fn duplicated_name() {}
}

mod dup_b {
    #[tokio::test]
    async fn duplicated_name() {}
}
"##;

    let found = extract_test_functions(sample);
    assert!(!found.contains_key("single_block_commented"));
    assert!(!found.contains_key("nested_block_commented"));
    assert!(!found.contains_key("line_commented"));
    assert!(!found.contains_key("inside_string_literal"));
    assert_eq!(found.get("ignored_plain"), Some(&vec![TestKind::Ignored]));
    assert_eq!(
        found.get("ignored_before_attr"),
        Some(&vec![TestKind::Ignored])
    );
    assert_eq!(
        found.get("ignored_via_cfg_attr"),
        Some(&vec![TestKind::Ignored])
    );
    assert_eq!(
        found.get("cfg_gated_feature"),
        Some(&vec![TestKind::CfgGated])
    );
    assert_eq!(
        found.get("cfg_gated_after_test"),
        Some(&vec![TestKind::CfgGated])
    );
    assert_eq!(
        found.get("inside_gated_module"),
        Some(&vec![TestKind::CfgGated])
    );
    assert_eq!(found.get("live_unit_test"), Some(&vec![TestKind::Live]));
    assert_eq!(
        found.get("duplicated_name"),
        Some(&vec![TestKind::Live, TestKind::Live])
    );

    // End-to-end markdown validation against a synthetic temp file verifies CfgGated and duplicate rejection.
    let tmp_dir = std::env::temp_dir().join(format!("oxi-tm-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let sample_path = tmp_dir.join("synthetic_tests.rs");
    std::fs::write(&sample_path, sample).unwrap();

    let cfg_md = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `synthetic_tests.rs::cfg_gated_feature` |
";
    let cfg_err = validate_threat_model_markdown(cfg_md, &tmp_dir).unwrap_err();
    assert!(cfg_err.contains("#[cfg(...)]"), "unexpected: {cfg_err}");

    let dup_md = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `synthetic_tests.rs::duplicated_name` |
";
    let dup_err = validate_threat_model_markdown(dup_md, &tmp_dir).unwrap_err();
    assert!(dup_err.contains("duplicate"), "unexpected: {dup_err}");

    let commented_md = "\
## 1. Auth
| ID | Threat | Security control | Verified by |
| --- | --- | --- | --- |
| TM-1.01 | Example | Control | `synthetic_tests.rs::nested_block_commented` |
";
    let commented_err = validate_threat_model_markdown(commented_md, &tmp_dir).unwrap_err();
    assert!(
        commented_err.contains("no #[test]/#[tokio::test] fn `nested_block_commented`"),
        "unexpected: {commented_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn versioning_doc_and_cross_links_satisfy_contract() {
    let repo = root();
    let versioning =
        std::fs::read_to_string(repo.join("docs/versioning.md")).expect("read docs/versioning.md");
    let version = env!("CARGO_PKG_VERSION");
    let client: serde_json::Value = serde_json::from_slice(
        &std::fs::read(repo.join("packages/oxi-auth-react/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(client["version"], version);
    assert_eq!(client["private"], true);
    assert!(versioning.contains(&format!("`v{version}`")));
    let changelog = std::fs::read_to_string(repo.join("CHANGELOG.md")).unwrap();
    assert!(
        changelog
            .lines()
            .any(|line| line == format!("## {version}"))
    );
    assert!(
        !versioning.contains('\u{2014}') && !versioning.contains('\u{2013}'),
        "docs/versioning.md must not contain em-dashes or en-dashes"
    );

    for required in [
        "Semantic Versioning",
        "patch",
        "minor",
        "major",
        "OpenAPI 3.1",
        "TypeScript",
        "docs/events.md",
        "oxi-auth:expand-contract",
        "SELECT *",
        "squawk",
        "migrations_contract",
        "just compat",
        "v0.2.1",
        "sealing_keys",
        "rewrap-secrets",
        "refresh_keys",
        "signing_keys",
    ] {
        assert!(
            versioning.contains(required),
            "docs/versioning.md is missing required contract topic `{required}`"
        );
    }

    let agents = std::fs::read_to_string(repo.join("AGENTS.md")).expect("read AGENTS.md");
    assert!(
        agents.contains("docs/versioning.md"),
        "AGENTS.md must link to docs/versioning.md"
    );
    assert!(
        agents.contains("docs/threat-model.md"),
        "AGENTS.md must link to docs/threat-model.md"
    );

    let readme = std::fs::read_to_string(repo.join("README.md")).expect("read README.md");
    assert!(
        readme.contains("docs/versioning.md"),
        "README.md must link to docs/versioning.md"
    );
    assert!(
        readme.contains("docs/threat-model.md"),
        "README.md must link to docs/threat-model.md"
    );
}

#[test]
fn secret_material_wrappers_derive_zeroize_on_drop() {
    // Negative cases: `ZeroizeOnDrop` alone does NOT satisfy the separate `Zeroize` token check,
    // comments and previous structs do not bleed into the target struct.
    let only_on_drop = "#[derive(Clone, ZeroizeOnDrop)]\npub struct Broken(String);\n";
    assert!(assert_struct_derives_zeroize_and_on_drop(only_on_drop, "test.rs", "Broken").is_err());

    let only_zeroize = "#[derive(Clone, Zeroize)]\npub struct HalfBroken(String);\n";
    assert!(
        assert_struct_derives_zeroize_and_on_drop(only_zeroize, "test.rs", "HalfBroken").is_err()
    );

    let from_neighbor = "\
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Previous(String);

pub struct Unprotected(String);
";
    assert!(
        assert_struct_derives_zeroize_and_on_drop(from_neighbor, "test.rs", "Unprotected").is_err()
    );

    let from_comment = "/* #[derive(Zeroize, ZeroizeOnDrop)] */\npub struct Commented(String);\n";
    assert!(
        assert_struct_derives_zeroize_and_on_drop(from_comment, "test.rs", "Commented").is_err()
    );

    let repo = root();
    let secret_src = std::fs::read_to_string(repo.join("crates/oxi-auth-core/src/secret.rs"))
        .expect("read secret.rs");
    for struct_name in [
        "SecretString",
        "SecretBytes",
        "ZeroizedString",
        "SealingKey",
    ] {
        assert_struct_derives_zeroize_and_on_drop(&secret_src, "secret.rs", struct_name)
            .unwrap_or_else(|err| panic!("{err}"));
    }

    let totp_src = std::fs::read_to_string(repo.join("crates/oxi-auth-core/src/totp.rs"))
        .expect("read totp.rs");
    assert_struct_derives_zeroize_and_on_drop(&totp_src, "totp.rs", "TotpSecret")
        .unwrap_or_else(|err| panic!("{err}"));

    let workspace_toml =
        std::fs::read_to_string(repo.join("Cargo.toml")).expect("read workspace Cargo.toml");
    for dep in ["argon2", "ed25519-dalek", "totp-rs"] {
        let line = workspace_toml
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{dep} =")))
            .unwrap_or_else(|| panic!("missing workspace dependency `{dep}` in Cargo.toml"));
        assert!(
            line.contains("\"zeroize\""),
            "workspace dependency `{dep}` must enable the `zeroize` feature: {line}"
        );
    }
}
