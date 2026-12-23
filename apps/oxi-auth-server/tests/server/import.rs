//! `import-people` and `finish-import` as an operator runs them.

use std::io::Write;
use std::process::Stdio;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::OsEntropy;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::erasure::Stage;
use oxi_auth_core::ports::{ErasureStore, MembershipStore, PeopleStore, SessionStore};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::session::NewSession;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::Installation;

// Same short password fixture as ARGON_SHORT in the core imported_passwords tests.
const HASH: &str = "$argon2id$v=19$m=1024,t=1,p=1$KDgS4bu9aBzpeYh5Stw9Pg$nxfl4b9iWmVZQdXLXDBTLT5kghesSur3/YuO/Cx/aio";

fn person(site: &Installation, address: &str, is_proved: bool) -> Value {
    json!({
        "v": 1,
        "id": Uuid::now_v7(),
        "state": "active",
        "name": "ImportFixture User",
        "locale": "en",
        "created_at": "2021-03-04T09:00:00Z",
        "contacts": [{
            "kind": "email",
            "value": address,
            "proved_at": is_proved.then_some("2021-03-04T09:05:00Z"),
        }],
        "password_hash": HASH,
        "memberships": [{
            "organization": site.tenant,
            "state": "active",
            "requires_second_factor": false,
            "roles": [],
        }],
        "consents": [],
    })
}

/// Whether it succeeded, and the lines of the report. The summary is the last one.
fn run(site: &Installation, arguments: &[&str], input: &str) -> (bool, Vec<Value>) {
    let mut process = site
        .command()
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = process.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let output = process.wait_with_output().unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    for text in [&report, &error] {
        assert!(
            !text.contains('@') && !text.contains("ImportFixture"),
            "{text}"
        );
    }
    let lines = report.lines().map(serde_json::from_str);
    let lines: Vec<Value> = lines.collect::<Result<_, _>>().unwrap();
    assert!(!lines.is_empty(), "{error}");
    (output.status.success(), lines)
}

fn lines(people: &[Value]) -> String {
    people.iter().map(|person| format!("{person}\n")).collect()
}

#[tokio::test]
async fn a_check_an_import_and_a_repeat_tell_the_same_story() {
    let site = Installation::new().await;
    let mut people = vec![
        person(&site, "one@example.org", true),
        person(&site, "waits@example.org", false),
        person(&site, "ONE@example.org", true),
        person(&site, crate::test_text::get("import_contact"), true),
    ];
    let mut forgotten = person(&site, "x@example.org", true);
    forgotten.as_object_mut().unwrap().remove("contacts");
    people.push(forgotten);
    let input = format!(
        "{}{{\"v\": 1, \"name\": \"ImportFixture\"\n\n",
        lines(&people)
    );

    let (sound, check) = run(&site, &["import-people", "--dry-run"], &input);
    assert!(!sound, "somebody is refused");
    let summary = check.last().unwrap();
    assert_eq!(summary["dry_run"], true);
    assert_eq!(summary["written"], false);
    assert_eq!(summary["batch_id"], Value::Null);
    assert_eq!(summary["would_create"], 3);
    assert_eq!(summary["created"], 0);
    assert_eq!(summary["already_imported"], 0);
    assert_eq!(summary["skipped"], 3);
    assert_eq!(summary["conflicts"], 1);
    assert_eq!(summary["errors"], 2);
    let refused = json!({ "address_taken": 1, "missing_field": 1, "unreadable": 1 });
    assert_eq!(summary["refused"], refused);
    let sign_in = json!({ "password": 1, "password_and_proof": 1, "needs_help": 1 });
    assert_eq!(summary["sign_in"], sign_in);
    let twin = check
        .iter()
        .find(|line| line["refused"] == "address_taken")
        .unwrap();
    assert_eq!(
        (&twin["id"], &twin["person"]),
        (&people[2]["id"], &people[0]["id"])
    );

    // `--check` remains a working alias for `--dry-run`.
    let (check_alias_ok, check_alias) = run(&site, &["import-people", "--check"], &input);
    assert!(!check_alias_ok);
    assert_eq!(check_alias.last().unwrap(), summary);

    let (_, import) = run(&site, &["import-people", "--portion", "1"], &input);
    let done = import.last().unwrap().clone();
    assert_eq!(done["dry_run"], false);
    assert_eq!(done["written"], true);
    assert!(
        done["batch_id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_some()
    );
    assert_eq!(done["created"], 3);
    assert_eq!(done["would_create"], 3);
    assert_eq!(done["refused"], summary["refused"]);
    assert_eq!(done["sign_in"], summary["sign_in"]);
    let (_, again) = run(&site, &["import-people"], &input);
    let again = again.last().unwrap();
    assert_eq!(
        (
            &again["created"],
            &again["unchanged"],
            &again["already_imported"]
        ),
        (&json!(0), &json!(3), &json!(3))
    );

    let (is_over, finished) = run(&site, &["finish-import"], "");
    assert!(!is_over, "old passwords are left");
    assert_eq!(
        finished[0],
        json!({ "forgotten": 3, "imported_passwords_left": 3 })
    );
}

/// The one who gives an address away stands after the one who gets it.
#[tokio::test]
async fn an_address_that_moves_backwards_is_tried_again_at_the_end() {
    let site = Installation::new().await;
    let mut people = [
        person(&site, "one@example.org", true),
        person(&site, "two@example.org", true),
    ];
    assert!(run(&site, &["import-people"], &lines(&people)).0);
    people[0]["contacts"][0]["value"] = json!("two@example.org");
    people[1]["contacts"][0]["value"] = json!("three@example.org");
    for arguments in [&["import-people", "--dry-run"][..], &["import-people"]] {
        let (sound, report) = run(&site, arguments, &lines(&people));
        assert!(sound, "{report:?}");
        assert_eq!(report.last().unwrap()["would_update"], 2);
    }
}

/// An unproved (typed) address that moves from A to B when B comes before A is retried even across
/// separate portions (`--portion 1`), and `--check` reports the same outcome as the real import.
#[tokio::test]
async fn a_typed_address_that_moves_backwards_is_retried_even_across_portions() {
    let site = Installation::new().await;
    let mut a = person(&site, "moving@example.org", true);
    let b = person(&site, "b-initial@example.org", true);
    assert!(run(&site, &["import-people"], &lines(&[a.clone(), b.clone()])).0);

    let mut b_moved = b.clone();
    b_moved["contacts"] = json!([{
        "kind": "email",
        "value": "moving@example.org",
        "proved_at": null,
    }]);
    a["contacts"][0]["value"] = json!("a-replacement@example.org");
    let input = lines(&[b_moved, a]);

    let (check_ok, check_report) = run(
        &site,
        &["import-people", "--check", "--portion", "1"],
        &input,
    );
    assert!(check_ok, "{check_report:?}");
    let (import_ok, import_report) = run(&site, &["import-people", "--portion", "1"], &input);
    assert!(import_ok, "{import_report:?}");

    let check_summary = check_report.last().unwrap();
    let import_summary = import_report.last().unwrap();
    assert_eq!(check_summary["dry_run"], true);
    assert_eq!(check_summary["would_update"], 2);
    assert_eq!(check_summary["updated"], 0);
    assert_eq!(import_summary["dry_run"], false);
    assert_eq!(import_summary["updated"], 2);
    assert_eq!(check_summary["left_out"], json!({}));
    assert_eq!(check_summary["sign_in"]["password_and_proof"], 1);
    assert_eq!(import_summary["sign_in"], check_summary["sign_in"]);
}

#[tokio::test]
async fn leaving_people_work_through_import_people_check_and_real_import() {
    let site = Installation::new().await;
    let asked_at = "2026-01-01T10:00:00Z";
    let until = "2026-01-31T10:00:00Z";

    let mut leaving_one = person(&site, "leave-one@example.org", true);
    leaving_one["state"] = json!({ "leaving": { "asked_at": asked_at, "until": until } });
    let leaving_one_id = Uuid::parse_str(leaving_one["id"].as_str().unwrap()).unwrap();

    let mut leaving_zero_grace = person(&site, "leave-zero@example.org", true);
    leaving_zero_grace["state"] = json!({ "leaving": { "asked_at": asked_at, "until": asked_at } });
    let leaving_zero_id = Uuid::parse_str(leaving_zero_grace["id"].as_str().unwrap()).unwrap();

    let mut bad_dates = person(&site, "leave-bad@example.org", true);
    bad_dates["state"] = json!({ "leaving": { "asked_at": until, "until": asked_at } });

    let mut bare_leaving = person(&site, "leave-bare@example.org", true);
    bare_leaving["state"] = json!("leaving");

    let input = lines(&[
        leaving_one.clone(),
        leaving_zero_grace.clone(),
        bad_dates,
        bare_leaving,
    ]);

    // 1. Rehearsal (--dry-run) reports exact counts without writing anything to PostgreSQL.
    let (check_ok, check_report) = run(&site, &["import-people", "--dry-run"], &input);
    assert!(!check_ok, "bad_dates and bare_leaving must be refused");
    let check_summary = check_report.last().unwrap();
    assert_eq!(check_summary["dry_run"], true);
    assert_eq!(check_summary["written"], false);
    assert_eq!(check_summary["batch_id"], Value::Null);
    assert_eq!(check_summary["would_create"], 2);
    assert_eq!(check_summary["created"], 0);
    assert_eq!(
        check_summary["refused"],
        json!({ "return_before_request": 1, "unreadable": 1 })
    );
    assert_eq!(check_summary["sign_in"], json!({ "erased": 2 }));
    assert!(
        site.store
            .find_open_erasure_of(leaving_one_id)
            .await
            .unwrap()
            .is_none(),
        "--dry-run must not persist erasure requests"
    );

    // 2. Real import matches --dry-run summary and creates real waiting erasure requests.
    let (import_ok, import_report) = run(&site, &["import-people"], &input);
    assert!(!import_ok);
    let import_summary = import_report.last().unwrap();
    assert_eq!(import_summary["dry_run"], false);
    assert_eq!(import_summary["written"], true);
    assert_eq!(import_summary["created"], 2);
    assert_eq!(import_summary["would_create"], 2);
    assert_eq!(import_summary["refused"], check_summary["refused"]);
    assert_eq!(import_summary["sign_in"], check_summary["sign_in"]);

    let snap_one = site
        .store
        .find_open_erasure_of(leaving_one_id)
        .await
        .unwrap()
        .expect("leaving_one waiting erasure");
    let expected_asked: DateTime<Utc> = asked_at.parse().unwrap();
    let expected_until: DateTime<Utc> = until.parse().unwrap();
    assert_eq!(snap_one.erasure.asked_at, expected_asked);
    assert_eq!(
        snap_one.erasure.stage,
        Stage::Waiting {
            until: expected_until,
            restart: None,
        }
    );
    let snap_zero = site
        .store
        .find_open_erasure_of(leaving_zero_id)
        .await
        .unwrap()
        .expect("leaving_zero_grace waiting erasure");
    assert_eq!(
        snap_zero.erasure.stage,
        Stage::Waiting {
            until: expected_asked,
            restart: None,
        }
    );

    // 3. After give_back on leaving_one, re-running --check and import-people does NOT put them
    //    back into leaving while leaving_zero stays unchanged cleanly.
    site.store
        .give_back(snap_one.erasure.id, Utc::now())
        .await
        .unwrap();
    let valid_input = lines(&[leaving_one, leaving_zero_grace]);
    for args in [&["import-people", "--check"][..], &["import-people"]] {
        let (ok, report) = run(&site, args, &valid_input);
        assert!(ok, "{report:?}");
        let summary = report.last().unwrap();
        assert_eq!(summary["unchanged"], 2);
        assert_eq!(summary["kept"], json!({ "state": 1 }));
        assert_eq!(summary["sign_in"], json!({ "erased": 1, "password": 1 }));
    }
    assert!(
        site.store
            .find_open_erasure_of(leaving_one_id)
            .await
            .unwrap()
            .is_none(),
        "repeat import must not re-open erasure after give_back"
    );
}

#[tokio::test]
async fn import_people_rollback_cli_handles_dry_run_fail_closed_and_skip_active() {
    let site = Installation::new().await;
    let alice = person(&site, "cli-rb-alice@example.org", true);
    let bob = person(&site, "cli-rb-bob@example.org", true);
    let alice_id = Uuid::parse_str(alice["id"].as_str().unwrap()).unwrap();
    let bob_id = Uuid::parse_str(bob["id"].as_str().unwrap()).unwrap();
    let input = lines(&[alice.clone(), bob.clone()]);

    // 1. Real import produces a tracked `batch_id`.
    let (ok, report) = run(&site, &["import-people"], &input);
    assert!(ok, "{report:?}");
    let summary = report.last().unwrap();
    assert_eq!(summary["dry_run"], false);
    assert_eq!(summary["created"], 2);
    let batch_id = summary["batch_id"].as_str().expect("batch_id UUID");

    // 2. Bob signs in (opening a real session & setting `first_signed_in_at`).
    let now = Utc::now();
    let bob_member = site
        .store
        .find_member(site.tenant, bob_id)
        .await
        .unwrap()
        .unwrap();
    let refresh = RefreshRow::open(
        Uuid::now_v7(),
        "https://example.org".to_owned(),
        &OsEntropy,
        now,
    )
    .unwrap();
    site.store
        .open_session(NewSession {
            dpop_jkt: None,
            tenant_id: site.tenant,
            place_id: site.tenant,
            membership_id: bob_member.membership_id,
            person_id: bob_id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: bob_member.person_epoch,
            membership_epoch: bob_member.session_epoch,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            new_device: None,
            now,
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
        })
        .await
        .unwrap();

    // 3. `import-people rollback --batch-id <id> --dry-run` reports aborted=true without writing.
    let (dry_ok, dry_out) = run(
        &site,
        &[
            "import-people",
            "rollback",
            "--batch-id",
            batch_id,
            "--dry-run",
        ],
        "",
    );
    assert!(
        !dry_ok,
        "dry-run without --skip-active reports abort when active users exist"
    );
    let dry_json = dry_out.last().unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["aborted"], true);
    assert_eq!(dry_json["found"], 2);
    assert_eq!(dry_json["eligible"], 1);
    assert_eq!(dry_json["rolled_back"], 0);
    assert_eq!(
        dry_json["skipped_active"][0]["person_id"],
        bob_id.to_string()
    );

    // 4. `import-people rollback --batch-id <id>` (without --skip-active) aborts fail-closed.
    let (abort_ok, abort_out) = run(
        &site,
        &["import-people", "rollback", "--batch-id", batch_id],
        "",
    );
    assert!(!abort_ok);
    assert_eq!(abort_out.last().unwrap()["aborted"], true);
    assert_eq!(abort_out.last().unwrap()["rolled_back"], 0);
    assert!(site.store.find_person(alice_id).await.unwrap().is_some());

    // 5. `import-people rollback --batch-id <id> --skip-active` removes Alice and keeps Bob.
    let (skip_ok, skip_out) = run(
        &site,
        &[
            "import-people",
            "rollback",
            "--batch-id",
            batch_id,
            "--skip-active",
        ],
        "",
    );
    assert!(skip_ok, "{skip_out:?}");
    let skip_json = skip_out.last().unwrap();
    assert_eq!(skip_json["dry_run"], false);
    assert_eq!(skip_json["aborted"], false);
    assert_eq!(skip_json["rolled_back"], 1);
    assert_eq!(skip_json["skipped_active"].as_array().unwrap().len(), 1);
    assert!(site.store.find_person(alice_id).await.unwrap().is_none());
    assert!(site.store.find_person(bob_id).await.unwrap().is_some());

    // 6. Re-importing Alice (same UUID + email) succeeds cleanly as `created: 1`.
    let (re_ok, re_out) = run(&site, &["import-people"], &lines(&[alice]));
    assert!(re_ok, "{re_out:?}");
    assert_eq!(re_out.last().unwrap()["created"], 1);
}
