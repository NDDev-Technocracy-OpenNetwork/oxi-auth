//! Commands that help a person back into their account.

use std::io::Write;
use std::process::{Output, Stdio};

use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::guessing::{self, Guess, GuessDecision, GuessLimits, GuessMethod, GuessSubject};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time;
use oxi_auth_core::ports::{
    AuditStore, ContactStore, CredentialStore, FactorStore, LetterStore, MembershipStore,
    RecoveryStore, TrustedPlaceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::{RecoveryOrigin, RecoveryPass, RemovalOutcome, RemovalProof};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::Connection;
use uuid::Uuid;

use crate::support::{IDENTIFIER, Installation, PASSWORD};

const NEW_PASSWORD: &str = "quiet orange river at midnight";

fn run(site: &Installation, args: &[&str], input: &str) -> Output {
    let mut child = site
        .command()
        .arg("account")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails before it reads has closed the pipe already.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

async fn stored_hash(site: &Installation, login: &str) -> Option<String> {
    let login: Contact = Email::parse(login).unwrap().into();
    let found = site.store.find_for_password(site.tenant, &login).await;
    let password = found.unwrap()?.password?;
    Some(password.hash.expose_secret().to_owned())
}

#[tokio::test]
async fn the_last_owner_gets_a_new_password_that_passes_the_same_check() {
    let site = Installation::with_alice().await;
    let old = stored_hash(&site, IDENTIFIER).await;
    let reset = ["reset-password", "--login", IDENTIFIER];

    let refused = run(&site, &reset, "every good boy deserves fudge\n");
    assert!(!refused.status.success());
    let told = String::from_utf8(refused.stderr).unwrap();
    assert!(!told.contains("fudge"), "{told}");
    let unknown = ["reset-password", "--login", "nobody@example.test"];
    assert!(!run(&site, &unknown, NEW_PASSWORD).status.success());
    assert_eq!(stored_hash(&site, IDENTIFIER).await, old);

    let done = run(&site, &reset, &format!("{NEW_PASSWORD}\n"));
    assert!(done.status.success(), "{done:?}");
    let answer: Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(answer["done"], true);
    let new = stored_hash(&site, IDENTIFIER).await;
    assert!(new.is_some() && new != old);
    let letters = site.store.take_letters(chrono::Utc::now(), 10).await;
    assert_eq!(letters.unwrap().len(), 1);

    let file = site.dir.join("password");
    crate::support::write_secret_file(&file, PASSWORD);
    let from_file = [&reset[..], &["--password-file", file.to_str().unwrap()]].concat();
    assert!(run(&site, &from_file, "").status.success());
    assert_ne!(stored_hash(&site, IDENTIFIER).await, new);
}

#[tokio::test]
async fn a_lost_address_and_a_waiting_organization_are_helped_from_the_server() {
    let site = Installation::with_alice().await;
    let new = "alice.new@example.test";
    let replace = ["replace-contact", "--lost", IDENTIFIER, "--new", new];
    assert!(run(&site, &replace, "").status.success());
    assert_eq!(stored_hash(&site, IDENTIFIER).await, None);
    assert!(stored_hash(&site, new).await.is_some());
    assert!(!run(&site, &replace, "").status.success(), "it is gone");

    let tenant = site.tenant.to_string();
    let ask = ["ask-for-confirmation", "--tenant-id", &tenant, "--asked"];
    let asked = [&ask[..], &["true"]].concat();
    assert!(run(&site, &asked, "").status.success());
    let confirm = ["confirm-recovery", "--login", new, "--tenant-id", &tenant];
    let nothing = run(&site, &confirm, "");
    assert!(!nothing.status.success(), "nobody waits");
    let login: Contact = Email::parse(new).unwrap().into();
    let alice = site.store.find_by_contact(&login).await.unwrap().unwrap();
    let now = chrono::Utc::now();
    let pass = RecoveryPass::new(
        site.tenant,
        alice.person_id,
        RecoveryOrigin::OwnContact {
            contact_id: alice.id,
        },
        None,
        now,
    );
    let token = pass.token().to_owned();
    one_time::put(&site.store, pass, now).await.unwrap();
    let hash = SecretString::new("hash");
    site.store
        .reset_password(&token, hash, false, &Occasion::at(now))
        .await
        .unwrap();
    let waits = async || {
        let member = site.store.find_member(site.tenant, alice.person_id).await;
        member.unwrap().unwrap().recovery_pending_since.is_some()
    };
    assert!(waits().await);
    assert!(run(&site, &confirm, "").status.success());
    assert!(!waits().await);

    // Server command reopens unknown devices for the second factor after a lockout.
    let wide = RateLimitPolicy::new(50, 900).unwrap();
    let limits = GuessLimits::new(wide, wide, wide, 2).unwrap();
    let sf_guess = Guess {
        method: GuessMethod::SecondFactor,
        subject: GuessSubject::Person(alice.person_id),
        device: None,
        network: "net",
    };
    for _ in 0..2 {
        let GuessDecision::Allowed(permit) = guessing::begin(&site.store, &limits, sf_guess)
            .await
            .unwrap()
        else {
            panic!("expected allowed");
        };
        let _ = permit.failed().await.unwrap();
    }
    assert!(matches!(
        guessing::begin(&site.store, &limits, sf_guess)
            .await
            .unwrap(),
        GuessDecision::Closed
    ));
    let reopen = ["reopen-second-factor", "--login", new];
    assert!(run(&site, &reopen, "").status.success());
    assert!(matches!(
        guessing::begin(&site.store, &limits, sf_guess)
            .await
            .unwrap(),
        GuessDecision::Allowed(_)
    ));
}

#[tokio::test]
async fn reopen_second_factor_audits_and_other_commands_ignore_unreachable_valkey() {
    let site = Installation::with_alice().await;
    let login: Contact = Email::parse(IDENTIFIER).unwrap().into();
    let alice = site.store.find_by_contact(&login).await.unwrap().unwrap();
    let tenant = site.tenant.to_string();

    // Emergency recovery commands that do not touch AttemptStore must work even when Valkey is
    // configured with an invalid or unreachable URL (which would fail `valkey_attempts`).
    let run_bad_valkey = |args: &[&str], input: &str| {
        let mut child = site
            .command()
            .args(["--valkey-url", "not-a-valid-valkey-url"])
            .arg("account")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    };
    let ask = run_bad_valkey(
        &[
            "ask-for-confirmation",
            "--tenant-id",
            &tenant,
            "--asked",
            "true",
        ],
        "",
    );
    assert!(
        ask.status.success(),
        "ask-for-confirmation must not touch Valkey: {}",
        String::from_utf8_lossy(&ask.stderr)
    );
    let reset = run_bad_valkey(
        &["reset-password", "--login", IDENTIFIER],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(
        reset.status.success(),
        "reset-password must not touch Valkey: {}",
        String::from_utf8_lossy(&reset.stderr)
    );

    // `account reopen-second-factor` must write a System audit entry to every active organization.
    let reopen = run(&site, &["reopen-second-factor", "--login", IDENTIFIER], "");
    assert!(
        reopen.status.success(),
        "reopen-second-factor failed: {}",
        String::from_utf8_lossy(&reopen.stderr)
    );
    let entries = site
        .store
        .read_audit(site.tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let reopened = entries
        .iter()
        .find(|entry| entry.action == "auth.second_factor_reopened")
        .unwrap_or_else(|| {
            panic!("expected auth.second_factor_reopened in audit_log: {entries:?}")
        });
    assert_eq!(reopened.actor_kind, "system");
    assert_eq!(reopened.target_id, Some(alice.person_id));
}

#[tokio::test]
async fn reset_password_remove_recent_wipes_thief_additions_keeps_old_2fa_and_audits() {
    let site = Installation::with_alice().await;
    let login: Contact = Email::parse(IDENTIFIER).unwrap().into();
    let alice = site.store.find_by_contact(&login).await.unwrap().unwrap();
    let now = chrono::Utc::now();
    let old_time = now - chrono::TimeDelta::days(10);

    // Seed an old (10-day) TOTP and backdate Alice's email so both are older than 7 days.
    let ring = SealingKeyRing::generate("key").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let old_totp = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: alice.person_id,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "prod-realm", alice.person_id, 1)
            .unwrap(),
        recovery_code_hashes: vec!["h1".to_owned()],
        created_at: old_time,
        expires_at: old_time + chrono::TimeDelta::minutes(15),
    };
    site.store
        .stage_pending_totp(old_totp.clone())
        .await
        .unwrap();
    site.store
        .confirm_pending_totp(
            alice.person_id,
            old_totp.enrollment_id,
            1,
            &Occasion::at(old_time),
        )
        .await
        .unwrap();
    {
        let mut conn = sqlx::PgConnection::connect(&site.database.identity_dsn)
            .await
            .unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT set_config('role', 'auth_identity', true), set_config('search_path', 'auth', true)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE contact SET verified_at = $2, created_at = $2 WHERE id = $1")
            .bind(alice.id)
            .bind(old_time)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Thief adds fresh email, fresh GitHub external identity, fresh passkey, and schedules Alice's
    // old email to leave.
    let thief_email: Contact = Email::parse("thief@example.test").unwrap().into();
    let thief_contact = site
        .store
        .add_contact(alice.person_id, &thief_email, now)
        .await
        .unwrap();
    site.store
        .confirm_contact(alice.person_id, thief_contact.id, &Occasion::at(now))
        .await
        .unwrap();
    site.store
        .make_primary(alice.person_id, thief_contact.id)
        .await
        .unwrap();
    site.store
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: site.tenant,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GitHub,
                issuer: "https://github.com".to_owned(),
                subject: "thief-gh-cli".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let thief_key = PasskeyRecord {
        id: Uuid::now_v7(),
        person_id: alice.person_id,
        rp_id: "auth.example.test".to_owned(),
        credential_id: "thief-cli-key".to_owned(),
        credential_json: json!({ "id": "thief-cli-key" }),
        sign_count: 0,
        backup_eligible: false,
        backup_state: false,
        label: "Thief".to_owned(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
    };
    let thief_key_id = thief_key.id;
    site.store
        .add_passkey(thief_key, &Occasion::at(now))
        .await
        .unwrap();
    let scheduled = site
        .store
        .remove_contact(
            alice.person_id,
            alice.id,
            RemovalProof::default(),
            &Occasion::at(now),
        )
        .await
        .unwrap();
    assert!(matches!(scheduled, RemovalOutcome::Scheduled { .. }));

    // Operator runs `account reset-password --login alice@example.test --remove-recent`.
    let reset = run(
        &site,
        &["reset-password", "--login", IDENTIFIER, "--remove-recent"],
        &format!("{NEW_PASSWORD}\n"),
    );
    assert!(
        reset.status.success(),
        "reset-password --remove-recent failed: {}",
        String::from_utf8_lossy(&reset.stderr)
    );

    // Thief's email and passkey are gone; Alice's email is primary with leaves_at cleared; old TOTP stays.
    let contacts = site.store.contacts_of(alice.person_id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].id, alice.id);
    assert!(contacts[0].is_primary);
    assert_eq!(contacts[0].leaves_at, None);
    let keys = site.store.list_passkeys(alice.person_id).await.unwrap();
    assert!(!keys.iter().any(|k| k.id == thief_key_id));
    let active_totp = site.store.get_active_totp(alice.person_id).await.unwrap();
    assert!(active_totp.is_some(), "old TOTP must stay intact");

    // Audit log recorded password_reset + every system cleanup action.
    let entries = site
        .store
        .read_audit(site.tenant, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    for expected in [
        "auth.password_reset",
        "auth.contact_removed",
        "auth.external_identity_unlinked",
        "auth.second_factor_removed",
    ] {
        assert!(
            entries.iter().any(|e| {
                e.action == expected
                    && e.actor_kind == "system"
                    && e.target_id == Some(alice.person_id)
            }),
            "missing system audit entry {expected} in {entries:?}"
        );
    }
}

#[tokio::test]
async fn server_reads_sign_in_rules_from_file_and_recovers_trusted_place_lockout() {
    let site = Installation::with_alice().await;
    site.write_keys("keys.json", 1, &[]);
    let rules_file = site.dir.join("sign-in-rules.json");
    std::fs::write(
        &rules_file,
        json!({
            "ways": ["email_code", "password"],
            "addresses": ["email"],
            "remember_days": null
        })
        .to_string(),
    )
    .unwrap();

    let server = site
        .serve_with(
            "keys.json",
            &["--sign-in-rules-file", rules_file.to_str().unwrap()],
        )
        .await;

    // Server serves the configured SignInRules on GET /v1/auth/sign-in/methods (not defaults).
    let (status, methods) = server.get("/v1/auth/sign-in/methods", None).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{methods}");
    assert_eq!(methods["ways"], json!(["email_code", "password"]));
    assert_eq!(methods["addresses"], json!(["email"]));
    assert!(methods.get("remember_days").is_none());

    // Turned-off phone address is refused by the live server.
    let resp = server
        .http
        .post(format!("{}/v1/auth/login", server.url))
        .json(&json!({
            "tenant_id": site.tenant,
            "identifier": "+1 202 555 0103",
            "password": PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"], "way_turned_off");

    // Lock Alice to trusted places -> login from loopback is refused -> CLI recovery fixes it!
    let login: Contact = Email::parse(IDENTIFIER).unwrap().into();
    let alice = site.store.find_by_contact(&login).await.unwrap().unwrap();
    site.store
        .set_member_only_from_trusted(site.tenant, alice.person_id, true, chrono::Utc::now())
        .await
        .unwrap();
    let resp = server
        .http
        .post(format!("{}/v1/auth/login", server.url))
        .json(&json!({
            "tenant_id": site.tenant,
            "identifier": IDENTIFIER,
            "password": PASSWORD
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"], "not_from_trusted_place");

    // CLI emergency command adds loopback network -> login works!
    let tenant = site.tenant.to_string();
    let add_net = [
        "add-trusted-network",
        "--tenant-id",
        &tenant,
        "--cidr",
        "127.0.0.0/8",
        "--label",
        "Loopback",
    ];
    assert!(run(&site, &add_net, "").status.success());
    let _token = site.sign_in(&server).await;

    // CLI emergency command lifts `only_from_trusted` for Alice.
    let lift = [
        "allow-from-anywhere",
        "--tenant-id",
        &tenant,
        "--login",
        IDENTIFIER,
    ];
    assert!(run(&site, &lift, "").status.success());
    let member = site
        .store
        .find_member(site.tenant, alice.person_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!member.only_from_trusted);

    server.stop();
}
