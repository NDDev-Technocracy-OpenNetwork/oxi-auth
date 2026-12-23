//! `docs/connect.md` quotes this project and references crate symbols in prose.
//!
//! 1. Every `rust` (including `rust,...`), `sql`, and `toml` block follows a line with a link to
//!    its file in `examples/host/`. A line `// ...` or `# ...` stands for omitted code.
//! 2. Every inline Rust path (`Type::Item`, `module::fn`) and `AuthRouterState` / crate method
//!    referenced in prose backticks is extracted and matched against a compile-checked witness so
//!    any nonexistent or renamed symbol (such as `ConfirmationRule::Needed`) fails CI.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const LINK: &str = "](../examples/host/";

#[derive(Debug)]
struct Quote {
    line: usize,
    file: String,
    /// Pieces between the omissions, each a list of lines without indentation.
    pieces: Vec<Vec<String>>,
}

fn trimmed(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect()
}

fn is_checked_fence(language: &str) -> bool {
    let lang = language.trim();
    lang == "rust" || lang.starts_with("rust,") || lang == "sql" || lang == "toml"
}

fn quotes(guide: &str) -> Vec<Quote> {
    let lines: Vec<&str> = guide.lines().collect();
    let mut found = Vec::new();
    let mut at = 0;
    let mut link = None;
    while at < lines.len() {
        let line = lines[at];
        if let Some((_, rest)) = line.split_once(LINK) {
            link = rest.split_once(')').map(|(file, _)| file.to_owned());
        }
        if let Some(language) = line.strip_prefix("```") {
            let end = (at + 1..lines.len())
                .find(|end| lines[*end] == "```")
                .expect("a block that ends");
            if is_checked_fence(language) {
                let block = lines[at + 1..end].join("\n");
                let block = trimmed(&block);
                found.push(Quote {
                    line: at + 1,
                    file: link
                        .take()
                        .unwrap_or_else(|| panic!("line {}: no link before the block", at + 1)),
                    pieces: block
                        .split(|line| line == "// ..." || line == "# ...")
                        .filter(|piece| !piece.is_empty())
                        .map(<[String]>::to_vec)
                        .collect(),
                });
            }
            at = end;
        }
        at += 1;
    }
    found
}

/// The pieces stand in the file one after another.
fn stands_in(quote: &Quote, source: &str) -> bool {
    let source = trimmed(source);
    let mut rest = &source[..];
    quote.pieces.iter().all(|piece| {
        let place = rest.windows(piece.len()).position(|lines| lines == piece);
        place.is_some_and(|place| {
            rest = &rest[place + piece.len()..];
            true
        })
    })
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract every Rust `::` path and `method()` call appearing inside inline backticks outside
/// fenced code blocks.
fn extract_inline_rust_symbols(guide: &str) -> BTreeSet<String> {
    let mut symbols = BTreeSet::new();
    let mut in_fence = false;
    for line in guide.lines() {
        if line.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some((_, after_open)) = rest.split_once('`') {
            let Some((token, after_close)) = after_open.split_once('`') else {
                break;
            };
            rest = after_close;

            // 1. Every `a::b` or `a::b::c` path segment inside the backtick span.
            let bytes = token.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                    let start = i;
                    while i < bytes.len() && is_ident_char(bytes[i]) {
                        i += 1;
                    }
                    let mut end = i;
                    while i + 2 < bytes.len()
                        && bytes[i] == b':'
                        && bytes[i + 1] == b':'
                        && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
                    {
                        i += 2;
                        while i < bytes.len() && is_ident_char(bytes[i]) {
                            i += 1;
                        }
                        end = i;
                    }
                    let candidate = &token[start..end];
                    if candidate.contains("::") {
                        symbols.insert(candidate.to_owned());
                    }
                } else {
                    i += 1;
                }
            }

            // 2. Direct `method()` or `recv.method()` calls written in prose backticks.
            if let Some(stem) = token.strip_suffix("()")
                && !stem.is_empty()
                && stem.bytes().all(|b| is_ident_char(b) || b == b'.')
            {
                symbols.insert(token.to_owned());
            }
        }
    }
    symbols
}

/// Compile-time witness for every inline Rust path and method call referenced in `docs/connect.md`.
///
/// Every entry listed here is type-checked by `rustc`: renaming, removing, or misspelling any
/// referenced type, variant, field, function, or method fails compilation in CI.
fn compile_checked_connect_symbols() -> BTreeSet<&'static str> {
    struct WitnessArgs<'a> {
        state: &'a std::sync::Arc<oxi_auth_axum::AuthRouterState>,
        caller: &'a oxi_auth_axum::AuthPrincipal,
        user: &'a oxi_auth_core::principal::InteractiveUser,
        db: &'a oxi_auth_pg::AuthDb,
        pg_store: &'a oxi_auth_pg::PgAuthStore,
        builder: oxi_auth_axum::AuthBuilder<
            oxi_auth_pg::PgAuthStore,
            oxi_auth_providers::StandardProviders,
        >,
        mail_sender: &'a oxi_auth_providers::ProjectMailSender,
        mail: &'a oxi_auth_core::mail::Mail,
        tx: oxi_auth_rls::TenantTx<'a, oxi_auth_rls::ReadWrite>,
        rls_pools: &'a oxi_auth_rls::RlsPools,
        tenant: oxi_auth_rls::TenantId,
        person_now: oxi_auth_core::people::PersonNow,
        new_person: &'a oxi_auth_core::people::NewPerson,
        key_set: oxi_auth_verify::KeySet,
        policy: oxi_auth_verify::AccessPolicy,
        isolation: &'a oxi_auth_pg::IsolationRule,
        raw_tx: &'a mut sqlx::Transaction<'a, sqlx::Postgres>,
    }

    async fn compile_witness(args: WitnessArgs<'_>) {
        use axum::extract::FromRef;
        use oxi_auth_axum::{
            AuthRouterState, AuthSetup, CrossSiteProtection, build_auth_routes, confirmation_of,
            require_access,
        };
        use oxi_auth_core::AuthError;
        use oxi_auth_core::contact::Contact;
        use oxi_auth_core::imported_password::mark_imported_hash;
        use oxi_auth_core::merge::{AllowMerges, MergePolicy};
        use oxi_auth_core::people::{NewContact, PeopleRules, PersonNow};
        use oxi_auth_core::ports::{
            AttemptStore, ConsentPolicy, InvitationStore, MailSender, ManagementStore, NoDocuments,
            RoleStore,
        };
        use oxi_auth_core::rights::{ConfirmationRule, PermissionCatalog, RoleTemplate};
        use oxi_auth_core::sign_in::SignInRules;
        use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier};

        let _ = oxi_auth_core::ports::BreachListKind::Production;
        let _ = &args.new_person.password_hash;
        let _ = mark_imported_hash;
        let _: fn(Contact, chrono::DateTime<chrono::Utc>) -> NewContact = NewContact::imported;
        let _ = AuthRouterState::builder::<
            oxi_auth_pg::PgAuthStore,
            oxi_auth_providers::StandardProviders,
        >;
        let _: fn(AuthSetup<oxi_auth_pg::PgAuthStore, oxi_auth_providers::StandardProviders>) -> _ =
            AuthRouterState::builder;
        let _ = build_auth_routes;
        let _: &CrossSiteProtection = args.state.cross_site();
        let _ = args.state.password_gate();
        let _ = args.state.password_hasher();
        let _ = args.state.letter_delivery();
        let _ = args.state.clock();
        let _: oxi_auth_axum::PreflightReport = args.state.preflight().await;
        let _: oxi_auth_axum::PreflightReport = args.builder.preflight().await;
        let _ = args
            .builder
            .trusted_proxies(Vec::new())
            .people_rules(PeopleRules::default())
            .sign_in_rules(SignInRules::general())
            .sign_in_rules(SignInRules::staff_admin());
        fn assert_builder_traits<
            S: oxi_auth_axum::AuthStore,
            P: oxi_auth_axum::AuthProviders,
            A: AttemptStore + 'static,
            M: MailSender + 'static,
            C: ConsentPolicy + 'static,
            G: MergePolicy + 'static,
        >(
            b: oxi_auth_axum::AuthBuilder<S, P>,
            a: A,
            m: M,
            c: C,
            g: G,
        ) {
            let _ = b
                .attempts(a)
                .mail_sender(m)
                .consent_policy(c)
                .merge_policy(g);
        }
        let _ = assert_builder_traits::<
            oxi_auth_pg::PgAuthStore,
            oxi_auth_providers::StandardProviders,
            oxi_auth_pg::PgAuthStore,
            oxi_auth_providers::ProjectMailSender,
            NoDocuments,
            AllowMerges,
        >;
        let _ = RoleStore::roles_of(args.pg_store, uuid::Uuid::nil()).await;
        fn assert_stores<T: RoleStore + InvitationStore + ManagementStore>(_: &T) {}
        assert_stores(args.pg_store);
        let _ = |t: RoleTemplate| t;
        let _ = match args.person_now {
            PersonNow::Merged { into, .. } => Some(into),
            _ => None,
        };
        let _: [ConfirmationRule; 3] = [
            ConfirmationRule::NotNeeded,
            ConfirmationRule::Person,
            ConfirmationRule::PersonOrDelegation,
        ];
        let _ = confirmation_of(args.state, args.user).await;
        let _ = require_access(args.state, args.caller, "bikes.view", uuid::Uuid::nil()).await;
        let _ = args.mail_sender.preview(args.mail);
        let _: [PrincipalKind; 2] = [PrincipalKind::Interactive, PrincipalKind::Service];
        let _ = AccessPolicy::new;
        let _ = TokenVerifier::with_key_set(args.policy, args.key_set);
        let _ = <TokenVerifier as FromRef<trails::ServiceState>>::from_ref;
        let _ = PermissionCatalog::of_project;
        let _: &mut sqlx::Transaction<'_, sqlx::Postgres> = args.raw_tx;
        let _ = args.tenant.as_uuid();
        let _: fn(AuthError) -> oxi_auth_rls::LendError<AuthError> =
            oxi_auth_rls::LendError::Borrower;
        let _ = args.isolation.role_statements("app", "id");
        let _ = args.rls_pools.verify_runtime_role().await;
        let _ = (args.tx, args.db);
    }
    let _ = compile_witness;

    BTreeSet::from([
        "BreachListKind::Production",
        "NewPerson::password_hash",
        "imported_password::mark_imported_hash",
        "NewContact::imported",
        "AuthRouterState::builder",
        "AuthBuilder::preflight",
        "AuthRouterState::preflight",
        "SignInRules::general",
        "SignInRules::staff_admin",
        "cross_site()",
        "password_gate()",
        "password_hasher()",
        "letter_delivery()",
        "clock()",
        "RoleStore::roles_of",
        "PersonNow::Merged",
        "ConfirmationRule::Person",
        "ConfirmationRule::PersonOrDelegation",
        "oxi_auth_axum::confirmation_of",
        "PrincipalKind::Interactive",
        "PrincipalKind::Service",
        "AccessPolicy::new",
        "TokenVerifier::with_key_set",
        "PermissionCatalog::of_project",
        "sqlx::Transaction",
        "tenant.as_uuid()",
        "LendError::Borrower",
        "IsolationRule::role_statements",
        "RlsPools::verify_runtime_role",
    ])
}

fn check_inline_symbols(guide: &str) -> Result<(), String> {
    let documented = extract_inline_rust_symbols(guide);
    let witnessed = compile_checked_connect_symbols();
    let missing: Vec<&String> = documented
        .iter()
        .filter(|sym| !witnessed.contains(sym.as_str()))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "docs/connect.md mentions unverified Rust symbol(s): {missing:?}; \
             fix the symbol name or add a compile-checked witness in examples/host/pedal/tests/guide.rs"
        ));
    }
    let stale: Vec<&&str> = witnessed
        .iter()
        .filter(|sym| !documented.contains(**sym))
        .collect();
    if !stale.is_empty() {
        return Err(format!(
            "examples/host/pedal/tests/guide.rs has stale witness(es) no longer in docs/connect.md: {stale:?}"
        ));
    }
    Ok(())
}

#[test]
fn first_run_inputs_are_documented() {
    let guide = include_str!("../../../../docs/connect.md");
    for setup in [
        include_str!("../src/found.rs"),
        include_str!("../src/main.rs"),
    ] {
        for entry in setup.split("env(\"").skip(1) {
            let (key, _) = entry.split_once('"').unwrap();
            assert!(
                guide.contains(&format!("`{key}`")),
                "missing {key} in the guide"
            );
        }
    }
    assert!(guide.contains("`PEDAL_COMPANY_ID`"));
}

#[test]
fn setup_quotes_the_host_dependencies_and_router_inputs() {
    let guide = include_str!("../../../../docs/connect.md");
    let quotes = quotes(guide);
    let quoted = |file: &str, prefix: &str| {
        quotes
            .iter()
            .filter(|quote| quote.file == file)
            .flat_map(|quote| quote.pieces.iter().flatten())
            .any(|line| line.starts_with(prefix))
    };
    let dependencies = include_str!("../Cargo.toml")
        .split_once("[dependencies]")
        .unwrap()
        .1
        .split_once("[dev-dependencies]")
        .unwrap()
        .0;
    for line in dependencies.lines() {
        if let Some((name, _)) = line.split_once(".workspace") {
            if name.starts_with("oxi-auth-") {
                let command = format!("cargo add {name} --git ");
                assert!(guide.contains(&command), "{name}");
            } else {
                assert!(quoted("Cargo.toml", &format!("{name} = ")), "{name}");
            }
        }
    }
    for prefix in [
        "let breached = BreachedPasswordFile::open(",
        "Ok(PasswordGate::new(",
        "let passwords = passwords()?",
        "let letters = mail::sender(",
        "pseudonym_salt: SecretString::new(",
        "auth::sign_in(",
    ] {
        assert!(quoted("pedal/src/main.rs", prefix), "{prefix}");
    }
}

#[tokio::test]
async fn local_filter_is_test_only_and_rejects_listed_passwords() {
    use oxi_auth_core::AuthError;
    use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
    use oxi_auth_core::ports::{BreachListKind, DynBreachChecker};
    use oxi_auth_core::secret::SecretString;
    use oxi_auth_core::weak_password::WeakPasswordList;
    use oxi_auth_providers::BreachedPasswordFile;
    use std::sync::Arc;

    let guide = include_str!("../../../../docs/connect.md");
    let fixture = "crates/oxi-auth-providers/testdata/breached-test.bin";
    assert!(guide.contains(fixture), "missing local test filter");
    assert!(guide.contains("export PEDAL_BREACH_FILE"));
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(fixture);
    let breached = BreachedPasswordFile::open(&path).unwrap();
    assert_ne!(breached.info().kind, BreachListKind::Production);
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(breached)),
        WeakPasswordList::builtin(),
    );
    assert_eq!(gate.breach_list_kind(), BreachListKind::Test);
    let context = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: Vec::new(),
    };
    let samples = fs::read_to_string(path.with_extension("txt")).unwrap();
    assert!(!samples.is_empty());
    for listed in samples.lines() {
        assert!(matches!(
            gate.admit(&SecretString::new(listed), &context).await,
            Err(AuthError::PasswordBreached)
        ));
    }
}

#[test]
fn key_file_template_opens_after_replacing_only_placeholders() {
    let guide = include_str!("../../../../docs/connect.md");
    let (template, _) = guide
        .split_once("## 6. Mount")
        .unwrap()
        .1
        .split_once("```json\n")
        .expect("KeyFile JSON template")
        .1
        .split_once("\n```")
        .unwrap();
    let mut file: serde_json::Value = serde_json::from_str(template).unwrap();
    for (index, (section, field)) in [
        ("access_jwt", "active_seed_hex"),
        ("id_jwt", "active_seed_hex"),
        ("sealing_keys", "active_key_hex"),
        ("refresh_keys", "active_key_hex"),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(file[section][field] == format!("<{section}>"), "{section}");
        file[section][field] = format!("{:02x}", index + 1).repeat(32).into();
    }
    let path = std::env::temp_dir().join(format!("pedal-keys-{}.json", uuid::Uuid::now_v7()));
    fs::write(&path, file.to_string()).unwrap();
    let opened = oxi_auth_providers::KeyFile::open(&path);
    fs::remove_file(path).unwrap();
    opened.unwrap();
}

#[test]
fn first_owner_sign_in_includes_the_email_challenge() {
    let guide = include_str!("../../../../docs/connect.md");
    let mut rest = guide;
    for step in [
        "pedal roles",
        "pedal migrate",
        "pedal found",
        "pedal serve",
        "POST /auth/staff/v1/auth/login",
        "mfa_challenge_id",
        "POST /auth/staff/v1/auth/mfa/email/start",
        "email_challenge_id",
        "POST /auth/staff/v1/auth/mfa/complete",
        "email_code",
        "GET /auth/staff/v1/auth/me",
    ] {
        rest = rest
            .split_once(step)
            .unwrap_or_else(|| panic!("missing {step}"))
            .1;
    }
}

#[test]
fn rider_login_body_matches_the_password_route() {
    let guide = include_str!("../../../../docs/connect.md");
    let (_, origin) = guide.split_once("`Origin: https://").unwrap();
    let (authority, _) = origin.split_once('`').unwrap();
    assert_eq!(authority, "pedal.example");
    assert!(guide.contains(&format!("`Host: {authority}`")));
    let (_, login) = guide
        .split_once("POST /auth/riders/v1/auth/login")
        .expect("rider login");
    let (body, after) = login
        .split_once("```json\n")
        .unwrap()
        .1
        .split_once("\n```")
        .unwrap();
    let company = uuid::Uuid::now_v7();
    let body = body.replace("<company UUID>", &company.to_string());
    let request: oxi_auth_core::dto::LoginRequest = serde_json::from_str(&body).unwrap();
    assert_eq!(request.tenant_id, company);
    assert!(request.identifier == "<rider email>" && request.password == "<password>");
    assert!(after.contains("GET /riders/me"));
    assert!(after.contains("Authorization: Bearer <access_token>"));
}

#[test]
fn every_quote_is_real_code() {
    let host = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let guide = fs::read_to_string(host.join("../../docs/connect.md")).unwrap();
    assert!(
        !guide.contains('\u{2014}') && !guide.contains('\u{2013}'),
        "docs/connect.md must not contain em-dashes or en-dashes"
    );
    let quotes = quotes(&guide);
    assert!(quotes.len() > 5, "only {} quotes were found", quotes.len());
    for quote in quotes {
        let source = fs::read_to_string(host.join(&quote.file)).unwrap();
        assert!(
            stands_in(&quote, &source),
            "docs/connect.md:{} differs from {}",
            quote.line,
            quote.file
        );
    }
}

#[test]
fn every_inline_rust_symbol_in_connect_md_is_compile_checked() {
    let host = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let guide = fs::read_to_string(host.join("../../docs/connect.md")).unwrap();
    if let Err(err) = check_inline_symbols(&guide) {
        panic!("{err}");
    }
}

#[test]
fn invalid_rust_symbol_in_connect_md_is_rejected() {
    let bad =
        "When a permission has `ConfirmationRule::Needed`, call `oxi_auth_axum::confirmation_of`.";
    let err = check_inline_symbols(bad).expect_err("ConfirmationRule::Needed must be rejected");
    assert!(
        err.contains("ConfirmationRule::Needed"),
        "expected ConfirmationRule::Needed in error: {err}"
    );
}

#[test]
fn a_changed_line_is_noticed() {
    let guide = "[`a.rs`](../examples/host/a.rs):\n\n```rust\nfn a() {\n// ...\n}\n```\n";
    let quote = &quotes(guide)[0];
    assert!(stands_in(quote, "fn a() {\n    one();\n}\n"));
    assert!(!stands_in(quote, "fn b() {\n    one();\n}\n"));
    assert!(!stands_in(quote, "}\nfn a() {\n"));
}
