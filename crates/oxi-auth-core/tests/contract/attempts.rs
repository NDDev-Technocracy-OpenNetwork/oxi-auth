//! What every `AttemptStore` has to do. A crate with a store includes this file with `#[path]` and
//! runs [`check_all`] on two connections to one real server.

use std::time::Duration;

use oxi_auth_core::Clock;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::device::{DeviceLevel, DeviceMark, DeviceNumber};
use oxi_auth_core::guessing::{
    self, Guess, GuessDecision, GuessLimits, GuessMethod, GuessPermit, GuessSubject,
};
use oxi_auth_core::ports::AttemptStore;
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::{SealingKeyRing, SystemClock};
use uuid::Uuid;

/// `a` and `b` stand for two copies of the server.
pub async fn check_all<S>(a: S, b: S)
where
    S: AttemptStore + Clone + Send + Sync + 'static,
{
    exactly_the_limit_passes(&a, &b).await;
    a_window_ends_by_itself(&a).await;
    a_count_without_a_window_stays(&a).await;
    an_attempt_can_be_given_back(&a).await;
    looking_does_not_count(&a).await;
    known_and_unknown_devices_are_apart(&a).await;
    a_network_is_judged_by_failures(&a).await;
    a_burst_of_guesses_gets_no_extra_attempts(&a, &b).await;
    the_last_failure_in_a_row_closes_unknown_devices(&a, &b).await;
    a_success_ends_the_row(&a).await;
    an_unknown_login_is_counted_alike(&a).await;
    reopening_password_leaves_second_factor_closed_while_recovery_code_still_passes(&a).await;
    recovery_code_has_its_own_recent_bucket_under_strict_totp_limits(&a).await;
}

fn key(name: &str) -> String {
    format!("{name}:{}", Uuid::now_v7())
}

const fn limit(max: u32, window_secs: Option<u64>) -> Limit {
    Limit { max, window_secs }
}

async fn exactly_the_limit_passes<S>(a: &S, b: &S)
where
    S: AttemptStore + Clone + Send + Sync + 'static,
{
    let key = key("burst");
    let tasks: Vec<_> = (0..200)
        .map(|i| {
            let store = if i % 2 == 0 { a.clone() } else { b.clone() };
            let key = key.clone();
            tokio::spawn(async move {
                store
                    .take(CountKey::recent(&key), limit(10, Some(60)))
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut allowed = Vec::new();
    for task in tasks {
        match task.await.unwrap() {
            Taken::Allowed { used } => allowed.push(used),
            Taken::Refused { retry_after_secs } => {
                assert!(retry_after_secs.is_some_and(|secs| (1..=60).contains(&secs)));
            }
        }
    }
    allowed.sort_unstable();
    assert_eq!(allowed, (1..=10).collect::<Vec<_>>(), "every number once");
}

async fn a_window_ends_by_itself<S: AttemptStore>(store: &S) {
    let key = key("window");
    let limit = limit(1, Some(2));
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    // A refused attempt does not move the end of the window.
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Refused {
            retry_after_secs: Some(1)
        }
    );
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    // The attempt of the window that has ended has nothing to return to.
    store.give_back(CountKey::recent(&key)).await.unwrap();
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert!(matches!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Refused { .. }
    ));
}

async fn a_count_without_a_window_stays<S: AttemptStore>(store: &S) {
    let key = key("forever");
    let limit = limit(2, None);
    for used in 1..=2 {
        assert_eq!(
            store.take(CountKey::recent(&key), limit).await.unwrap(),
            Taken::Allowed { used }
        );
    }
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Refused {
            retry_after_secs: None
        }
    );
    store.clear(CountKey::recent(&key)).await.unwrap();
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );
}

async fn an_attempt_can_be_given_back<S: AttemptStore>(store: &S) {
    let key = key("back");
    let limit = limit(1, Some(60));
    // Nothing to give back is not a debt.
    store.give_back(CountKey::recent(&key)).await.unwrap();
    store.take(CountKey::recent(&key), limit).await.unwrap();
    store.give_back(CountKey::recent(&key)).await.unwrap();
    store.give_back(CountKey::recent(&key)).await.unwrap();
    assert_eq!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Allowed { used: 1 }
    );
    assert!(matches!(
        store.take(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Refused {
            retry_after_secs: Some(1..=60)
        }
    ));
}

async fn looking_does_not_count<S: AttemptStore>(store: &S) {
    let key = key("look");
    let limit = limit(1, Some(60));
    for _ in 0..3 {
        assert_eq!(
            store.peek(CountKey::recent(&key), limit).await.unwrap(),
            Taken::Allowed { used: 0 }
        );
    }
    store.take(CountKey::recent(&key), limit).await.unwrap();
    assert!(matches!(
        store.peek(CountKey::recent(&key), limit).await.unwrap(),
        Taken::Refused {
            retry_after_secs: Some(1..=60)
        }
    ));
}

/// 3 attempts for a device, 5 for a network, `row` failures in a row.
fn limits(row: u32) -> GuessLimits {
    let device = RateLimitPolicy::new(3, 60).unwrap();
    let network = RateLimitPolicy::new(5, 60).unwrap();
    GuessLimits::new(device, device, network, row).unwrap()
}

fn device_of(person: Uuid) -> DeviceNumber {
    let ring = SealingKeyRing::generate("seal-v1").unwrap();
    let now = SystemClock.now();
    DeviceMark::default()
        .remember(&ring, person, DeviceLevel::FirstStep, &OsEntropy, now)
        .unwrap()
        .recognise(&ring, person, DeviceLevel::FirstStep, now)
        .unwrap()
}

fn guess<'a>(person: Uuid, device: Option<DeviceNumber>, network: &'a str) -> Guess<'a> {
    Guess {
        method: GuessMethod::Password,
        subject: GuessSubject::Person(person),
        device,
        network,
    }
}

async fn allowed<'s, S: AttemptStore>(
    store: &'s S,
    limits: &GuessLimits,
    guess: Guess<'_>,
) -> Option<GuessPermit<'s, S>> {
    match guessing::begin(store, limits, guess).await.unwrap() {
        GuessDecision::Allowed(permit) => Some(permit),
        GuessDecision::Wait { retry_after_secs } => {
            assert!((1..=60).contains(&retry_after_secs));
            None
        }
        GuessDecision::Closed => None,
    }
}

/// Fail until refused. Returns how many times the secret would have been compared.
async fn fail_all<S: AttemptStore>(store: &S, limits: &GuessLimits, guess: Guess<'_>) -> u32 {
    let mut compared = 0;
    while let Some(permit) = allowed(store, limits, guess).await {
        let _ = permit.failed().await.unwrap();
        compared += 1;
        assert!(compared < 50, "no limit at all");
    }
    compared
}

async fn known_and_unknown_devices_are_apart<S: AttemptStore>(store: &S) {
    let limits = limits(100);
    let person = Uuid::now_v7();
    let own = Some(device_of(person));
    // Every guess comes from a network of its own, so only the count of the person can stop it.
    let mut compared = 0;
    loop {
        let network = key("net");
        let Some(permit) = allowed(store, &limits, guess(person, None, &network)).await else {
            break;
        };
        let _ = permit.failed().await.unwrap();
        compared += 1;
    }
    assert_eq!(compared, 3, "all unknown devices share one count");

    let home = key("home");
    let permit = allowed(store, &limits, guess(person, own, &home)).await;
    permit
        .expect("the owner's device is open")
        .succeeded()
        .await
        .unwrap();
    // Another person and another device of the same person are not affected either.
    let other = guess(Uuid::now_v7(), None, &home);
    assert!(allowed(store, &limits, other).await.is_some());
    let second = guess(person, Some(device_of(person)), &home);
    assert!(allowed(store, &limits, second).await.is_some());
    // The second factor has a count of its own.
    let factor = Guess {
        method: GuessMethod::SecondFactor,
        ..guess(person, None, &home)
    };
    assert!(allowed(store, &limits, factor).await.is_some());

    // The known device runs out as well, and then shares the count of unknown ones, already used up.
    assert_eq!(fail_all(store, &limits, guess(person, own, &home)).await, 3);

    guessing::reopen_unknown_devices(store, person, GuessMethod::Password)
        .await
        .unwrap();
    assert!(
        allowed(store, &limits, guess(person, None, &home))
            .await
            .is_some()
    );
}

async fn a_network_is_judged_by_failures<S: AttemptStore>(store: &S) {
    let limits = limits(100);
    let library = key("library");
    for _ in 0..30 {
        let reader = guess(Uuid::now_v7(), None, &library);
        let permit = allowed(store, &limits, reader).await;
        permit
            .expect("a success is not held against the network")
            .succeeded()
            .await
            .unwrap();
    }
    for _ in 0..5 {
        let victim = guess(Uuid::now_v7(), None, &library);
        let permit = allowed(store, &limits, victim).await.unwrap();
        let _ = permit.failed().await.unwrap();
    }
    let reader = Uuid::now_v7();
    assert!(
        allowed(store, &limits, guess(reader, None, &library))
            .await
            .is_none()
    );
    let known = guess(reader, Some(device_of(reader)), &library);
    assert!(
        allowed(store, &limits, known).await.is_some(),
        "a known device is not stopped"
    );
    let elsewhere = key("elsewhere");
    assert!(
        allowed(store, &limits, guess(reader, None, &elsewhere))
            .await
            .is_some()
    );
}

async fn a_burst_of_guesses_gets_no_extra_attempts<S>(a: &S, b: &S)
where
    S: AttemptStore + Clone + Send + Sync + 'static,
{
    let person = Uuid::now_v7();
    let tasks: Vec<_> = (0..200)
        .map(|i| {
            let store = if i % 2 == 0 { a.clone() } else { b.clone() };
            tokio::spawn(async move {
                let network = key("net");
                let permit = allowed(&store, &limits(100), guess(person, None, &network)).await;
                match permit {
                    Some(permit) => {
                        let _ = permit.failed().await.unwrap();
                        true
                    }
                    None => false,
                }
            })
        })
        .collect();
    let mut compared = 0;
    for task in tasks {
        compared += u32::from(task.await.unwrap());
    }
    assert_eq!(compared, 3);
}

async fn the_last_failure_in_a_row_closes_unknown_devices<S>(a: &S, b: &S)
where
    S: AttemptStore + Clone + Send + Sync + 'static,
{
    let person = Uuid::now_v7();
    let wide = RateLimitPolicy::new(1_000, 60).unwrap();
    let limits = GuessLimits::new(wide, wide, wide, 20).unwrap();
    let tasks: Vec<_> = (0..60)
        .map(|i| {
            let store = if i % 2 == 0 { a.clone() } else { b.clone() };
            tokio::spawn(async move {
                match allowed(&store, &limits, guess(person, None, "row")).await {
                    Some(permit) => Some(permit.failed().await.unwrap().closed_unknown_devices),
                    None => None,
                }
            })
        })
        .collect();
    let mut answers = Vec::new();
    for task in tasks {
        answers.extend(task.await.unwrap());
    }
    assert_eq!(answers.len(), 20, "compared no more than the row allows");
    assert_eq!(
        answers.iter().filter(|closed| **closed).count(),
        1,
        "said once"
    );

    let decision = guessing::begin(a, &limits, guess(person, None, "row"))
        .await
        .unwrap();
    assert!(matches!(decision, GuessDecision::Closed));
    let own = guess(person, Some(device_of(person)), "row");
    let permit = allowed(a, &limits, own)
        .await
        .expect("the owner's device is open");
    // A sign-in from a known device does not open unknown ones, a confirmation does.
    permit.succeeded().await.unwrap();
    let decision = guessing::begin(a, &limits, guess(person, None, "row"))
        .await
        .unwrap();
    assert!(matches!(decision, GuessDecision::Closed));
    guessing::reopen_unknown_devices(a, person, GuessMethod::Password)
        .await
        .unwrap();
    assert!(
        allowed(a, &limits, guess(person, None, "row"))
            .await
            .is_some()
    );
}

async fn a_success_ends_the_row<S: AttemptStore>(store: &S) {
    let wide = RateLimitPolicy::new(1_000, 60).unwrap();
    let limits = GuessLimits::new(wide, wide, wide, 3).unwrap();
    let person = Uuid::now_v7();
    let attempt = guess(person, None, "row");
    for _ in 0..4 {
        for _ in 0..2 {
            let permit = allowed(store, &limits, attempt).await.unwrap();
            assert!(!permit.failed().await.unwrap().closed_unknown_devices);
        }
        // Something that is not a guess leaves no trace.
        allowed(store, &limits, attempt)
            .await
            .unwrap()
            .release()
            .await
            .unwrap();
        allowed(store, &limits, attempt)
            .await
            .unwrap()
            .succeeded()
            .await
            .unwrap();
    }
    // An attempt nobody has finished, such as a cut connection, stays counted.
    for _ in 0..3 {
        drop(allowed(store, &limits, attempt).await.unwrap());
    }
    assert!(allowed(store, &limits, attempt).await.is_none());
}

async fn an_unknown_login_is_counted_alike<S: AttemptStore>(store: &S) {
    let limits = limits(100);
    let login = key("login");
    let network = key("net");
    let attempt = Guess {
        subject: GuessSubject::UnknownLogin(&login),
        ..guess(Uuid::nil(), None, &network)
    };
    assert_eq!(fail_all(store, &limits, attempt).await, 3);
}

async fn reopening_password_leaves_second_factor_closed_while_recovery_code_still_passes<
    S: AttemptStore,
>(
    store: &S,
) {
    let wide = RateLimitPolicy::new(50, 60).unwrap();
    let limits = GuessLimits::new(wide, wide, wide, 3).unwrap();
    let person = Uuid::now_v7();
    let sf_guess = Guess {
        method: GuessMethod::SecondFactor,
        subject: GuessSubject::Person(person),
        device: None,
        network: "net-sf",
    };
    for _ in 0..3 {
        let permit = allowed(store, &limits, sf_guess).await.unwrap();
        let _ = permit.failed().await.unwrap();
    }
    assert!(matches!(
        guessing::begin(store, &limits, sf_guess).await.unwrap(),
        GuessDecision::Closed
    ));

    // Reopening password does NOT reopen second factor.
    guessing::reopen_unknown_devices(store, person, GuessMethod::Password)
        .await
        .unwrap();
    assert!(matches!(
        guessing::begin(store, &limits, sf_guess).await.unwrap(),
        GuessDecision::Closed
    ));

    // A 128-bit recovery code is not blocked by the consecutive-failure lock.
    let permit = match guessing::begin_recovery_code(store, &limits, person, None, "net-sf")
        .await
        .unwrap()
    {
        GuessDecision::Allowed(permit) => permit,
        GuessDecision::Wait { retry_after_secs } => {
            panic!("unexpected wait {retry_after_secs}s for recovery code")
        }
        GuessDecision::Closed => panic!("recovery code must not be blocked by row lock"),
    };
    permit.succeeded().await.unwrap();

    // Explicitly reopening second factor opens unknown devices again.
    guessing::reopen_unknown_devices(store, person, GuessMethod::SecondFactor)
        .await
        .unwrap();
    assert!(allowed(store, &limits, sf_guess).await.is_some());
}

async fn recovery_code_has_its_own_recent_bucket_under_strict_totp_limits<S: AttemptStore>(
    store: &S,
) {
    let strict = RateLimitPolicy::new(5, 900).unwrap();
    let net = RateLimitPolicy::new(200, 900).unwrap();
    let limits = GuessLimits::new(strict, strict, net, 5).unwrap();
    let person = Uuid::now_v7();
    let sf_guess = Guess {
        method: GuessMethod::SecondFactor,
        subject: GuessSubject::Person(person),
        device: None,
        network: "net-strict",
    };

    // Exhaust the 5/15m TOTP recent window and row lock.
    for _ in 0..5 {
        let permit = allowed(store, &limits, sf_guess).await.unwrap();
        let _ = permit.failed().await.unwrap();
    }
    assert!(matches!(
        guessing::begin(store, &limits, sf_guess).await.unwrap(),
        GuessDecision::Wait { .. } | GuessDecision::Closed
    ));

    // A 128-bit recovery code must STILL be allowed immediately (own recent bucket).
    let permit = match guessing::begin_recovery_code(store, &limits, person, None, "net-strict")
        .await
        .unwrap()
    {
        GuessDecision::Allowed(permit) => permit,
        GuessDecision::Wait { retry_after_secs } => {
            panic!("recovery code must not wait {retry_after_secs}s on TOTP recent bucket")
        }
        GuessDecision::Closed => panic!("recovery code must not be blocked by row lock"),
    };
    permit.succeeded().await.unwrap();

    // Recovery codes themselves are still rate-limited to 5 attempts per 15 minutes.
    for _ in 0..5 {
        let GuessDecision::Allowed(permit) =
            guessing::begin_recovery_code(store, &limits, person, None, "net-strict")
                .await
                .unwrap()
        else {
            panic!("expected recovery code attempt to be allowed within 5/15m");
        };
        let _ = permit.failed().await.unwrap();
    }
    assert!(matches!(
        guessing::begin_recovery_code(store, &limits, person, None, "net-strict")
            .await
            .unwrap(),
        GuessDecision::Wait { .. }
    ));

    // Reopening second factor clears the recovery-code unknown-device recent bucket as well.
    guessing::reopen_unknown_devices(store, person, GuessMethod::SecondFactor)
        .await
        .unwrap();
    assert!(matches!(
        guessing::begin_recovery_code(store, &limits, person, None, "net-strict")
            .await
            .unwrap(),
        GuessDecision::Allowed(_)
    ));
}
