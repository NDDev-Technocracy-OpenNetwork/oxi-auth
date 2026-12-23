//! The time of a refusal must not tell whether a person exists and which hash is stored.

use std::time::{Duration, Instant};

use oxi_auth_core::SecretString;
use oxi_auth_core::imported_password::mark_imported_hash;
use oxi_auth_core::password::{Argon2Policy, PasswordCheck};
use oxi_auth_core::ports::AsyncPasswordHasher;
use oxi_auth_providers::TokioPasswordHasher;
use oxi_auth_providers::password_pool::DEFAULT_MAX_WAIT;

const PLAIN: &str = "synthetic-old-pass";
const ARGON_64M: &str = "$argon2id$v=19$m=65536,t=3,p=4$hzpeG1ewfhotWhnfvkohJg$Mo200aFVMaeY0hOLNLOAT70nC9j6fIPLVFgNE/m7lh8";
const ARGON_19M: &str = "$argon2id$v=19$m=19456,t=2,p=1$LWfeXXu26gQG/y2ZWsYNeg$+PXkRzltWAcIGoncixdl0zZsKlGQsc0byUh21eggsoY";

const AT_ONCE: usize = 4;

/// Not one check per core, so that the tests leave room for each other.
async fn with_imported() -> TokioPasswordHasher {
    TokioPasswordHasher::new(Argon2Policy::owasp_default(), AT_ONCE, DEFAULT_MAX_WAIT)
        .unwrap()
        .with_imported_passwords()
        .await
        .unwrap()
}

/// What can stand in the database for a login somebody tries.
fn accounts() -> Vec<(&'static str, Option<String>)> {
    vec![
        ("unknown login", None),
        ("own hash", Some(ARGON_19M.to_owned())),
        ("imported argon2id 64 MiB", mark_imported_hash(ARGON_64M)),
        ("imported argon2id 19 MiB", mark_imported_hash(ARGON_19M)),
        ("erased person", Some("!erased:4f2c1a".to_owned())),
        ("unknown text", Some("imported:something else".to_owned())),
    ]
}

/// Median time of a refusal for every account. In every round all of them sign in, as many at once
/// as the hasher checks, so that a change of the load meets all of them.
async fn medians(
    hasher: &TokioPasswordHasher,
    typed: &str,
    rounds: usize,
) -> Vec<(&'static str, Duration)> {
    let accounts = accounts();
    let mut times = vec![Vec::new(); accounts.len()];
    for _ in 0..rounds {
        for (accounts, times) in accounts.chunks(AT_ONCE).zip(times.chunks_mut(AT_ONCE)) {
            let answers: Vec<_> = accounts
                .iter()
                .map(|(_, stored)| {
                    let (hasher, stored) = (hasher.clone(), stored.clone());
                    let typed = SecretString::new(typed);
                    tokio::spawn(async move {
                        let started = Instant::now();
                        let answer = hasher.check_sign_in(typed, stored).await.unwrap();
                        assert!(matches!(answer, PasswordCheck::Refused));
                        started.elapsed()
                    })
                })
                .collect();
            for (answer, times) in answers.into_iter().zip(times) {
                times.push(answer.await.unwrap());
            }
        }
    }
    accounts
        .iter()
        .zip(times)
        .map(|((name, _), mut times)| {
            times.sort_unstable();
            (*name, times[times.len() / 2])
        })
        .collect()
}

/// Accounts must not differ. A busy computer delays now one of them and now another, so a
/// difference counts only if it shows up every time.
async fn equal_medians(hasher: &TokioPasswordHasher, typed: &str) -> Duration {
    let mut report = String::new();
    for _ in 0..4 {
        let medians = medians(hasher, typed, 3).await;
        let times = || medians.iter().map(|(_, time)| *time);
        let (shortest, longest) = (times().min().unwrap(), times().max().unwrap());
        if longest - shortest < Duration::from_millis(10) {
            return shortest;
        }
        report = format!("{medians:?}");
    }
    panic!("the time tells the accounts apart: {report}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_takes_the_same_time_for_every_account() {
    let hasher = with_imported().await;
    let one_form = equal_medians(&hasher, "a wrong password").await;
    // The decomposed letter makes two forms. That is seen in the text that was typed, so the longer
    // answer tells nothing about the account.
    let two_forms = equal_medians(&hasher, "a wrong password e\u{301}").await;
    assert!(two_forms > one_form, "{one_form:?} {two_forms:?}");
    // And it does not count as a slow computer: the next person waits no longer than before.
    let next = equal_medians(&hasher, "a wrong password").await;
    assert!(next * 4 < two_forms * 3, "{next:?} {two_forms:?}");
}

/// Prints the table for a person: `cargo test -p oxi-auth-providers --release --test
/// sign_in_time -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement for a person, not a check"]
async fn print_the_times_of_a_refusal() {
    let checker = oxi_auth_core::password::PasswordHasher::default();
    println!("without waiting:");
    for (name, stored) in accounts() {
        let mut times: Vec<_> = (0..15)
            .map(|_| {
                let started = Instant::now();
                checker
                    .check_sign_in(&SecretString::new("a wrong password"), stored.as_deref())
                    .unwrap();
                started.elapsed()
            })
            .collect();
        times.sort_unstable();
        println!("  {name:26} {:?}", times[times.len() / 2]);
    }
    let started = Instant::now();
    let hasher = with_imported().await;
    println!("the start takes {:?} longer", started.elapsed());
    println!("as people see it:");
    for (name, time) in medians(&hasher, "a wrong password", 15).await {
        println!("  {name:26} {time:?}");
    }
}

#[tokio::test]
async fn imported_passwords_are_closed_until_the_project_turns_them_on() {
    let stored = mark_imported_hash(ARGON_19M);
    let closed = TokioPasswordHasher::default_owasp();
    let answer = closed
        .check_sign_in(SecretString::new(PLAIN), stored.clone())
        .await
        .unwrap();
    assert!(matches!(answer, PasswordCheck::Refused));

    let open = closed.with_imported_passwords().await.unwrap();
    let answer = open
        .check_sign_in(SecretString::new(PLAIN), stored)
        .await
        .unwrap();
    assert!(matches!(
        answer,
        PasswordCheck::Accepted {
            replacement: Some(_)
        }
    ));
}

/// More people than places: nobody is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_people_at_once_get_the_right_answers() {
    let hasher = with_imported().await;
    let stored = mark_imported_hash(ARGON_64M);
    let people: Vec<_> = (0..12)
        .map(|i| {
            let (hasher, stored) = (hasher.clone(), stored.clone());
            tokio::spawn(async move {
                let right = i % 2 == 0;
                let typed = if right { PLAIN } else { "a wrong password" };
                let answer = hasher
                    .check_sign_in(SecretString::new(typed), stored)
                    .await
                    .unwrap();
                matches!(answer, PasswordCheck::Accepted { .. }) == right
            })
        })
        .collect();
    for person in people {
        assert!(person.await.unwrap());
    }
}
