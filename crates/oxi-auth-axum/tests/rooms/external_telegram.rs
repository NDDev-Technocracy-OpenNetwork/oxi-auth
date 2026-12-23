//! Telegram: on a website through its OIDC provider and in a Mini App. Both lead to one person.

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::COOKIE;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer;
use hmac::{Hmac, KeyInit, Mac};
use oxi_auth_axum::OAUTH_BROWSER_BINDING_COOKIE;
use oxi_auth_core::SecretString;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::oauth::TelegramEnvironment;
use oxi_auth_core::ports::PlaceStore;
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

use crate::fakes::telegram::{FakeTelegram, PAGE};
use crate::support::{TELEGRAM_BOT_ID, TestEnv, extract_named_cookie_pair, send_json};

const SECOND_BOT: (&str, &str) = ("999999", "999999:SecondBotToken");
const TEST_BOT: (&str, &str) = ("777777", "777777:TestServerBotToken");

struct Telegram {
    fake: FakeTelegram,
    app: Router,
    tenant: Uuid,
    env: TestEnv,
}

impl Telegram {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let fake = FakeTelegram::start().await;
        let config = fake.config();
        let app = env.app_with(|mut b| {
            b = b.oauth_provider("telegram", config);
            for ((id, token), environment) in [
                (SECOND_BOT, TelegramEnvironment::Production),
                (TEST_BOT, TelegramEnvironment::Test),
            ] {
                b = b.telegram_bot(
                    id,
                    oxi_auth_axum::TelegramBotConfig {
                        bot_id: id.to_owned(),
                        bot_token: SecretString::new(token),
                        environment,
                        third_party_ed25519_pubkey: env.telegram_key.verifying_key(),
                        max_age_secs: 300,
                    },
                );
            }
            b
        });
        let tenant = env.tenant("tenant-a").await;
        env.pg.set_self_signup(tenant, true).await.unwrap();
        Self {
            env,
            fake,
            app,
            tenant,
        }
    }

    async fn start_on_site(&self, scopes: &[&str]) -> (StatusCode, axum::http::HeaderMap, Value) {
        send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/start",
            &[],
            json!({
                "tenant_id": self.tenant, "provider_id": "telegram", "redirect_uri": PAGE,
                "scopes": scopes
            }),
        )
        .await
    }

    async fn on_site(&self, id: Option<&str>) -> (StatusCode, Value) {
        let (status, headers, body) = self.start_on_site(&["openid", "profile"]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let address = body["authorization_url"].as_str().unwrap();
        assert!(address.contains("code_challenge_method=S256"));
        self.fake.sign_in_as(id).await;
        let cookie = extract_named_cookie_pair(&headers, OAUTH_BROWSER_BINDING_COOKIE);
        let (status, _, body) = send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/callback",
            &[(COOKIE.as_str(), &cookie)],
            json!({"state": body["state"], "code": "c", "redirect_uri": PAGE}),
        )
        .await;
        (status, body)
    }

    /// Launch data of a Mini App with both signatures.
    fn launch(&self, (bot_id, token): (&str, &str), person_id: &str) -> String {
        let date = self.env.clock.now().timestamp();
        let user = format!(r#"{{"id":{person_id},"first_name":"Aigerim"}}"#);
        let signature = self
            .env
            .telegram_key
            .sign(format!("{bot_id}:WebAppData\nauth_date={date}\nuser={user}").as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        let mac = |key: &[u8], message: &str| {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
            mac.update(message.as_bytes());
            mac.finalize().into_bytes()
        };
        let secret = mac(b"WebAppData", token);
        let hash = hex::encode(mac(
            &secret,
            &format!("auth_date={date}\nsignature={signature}\nuser={user}"),
        ));
        let user: String = url::form_urlencoded::byte_serialize(user.as_bytes()).collect();
        format!("auth_date={date}&user={user}&signature={signature}&hash={hash}")
    }

    async fn in_mini_app(&self, bot_id: &str, data: &str, ed25519: bool) -> (StatusCode, Value) {
        self.in_mini_app_of(self.tenant, bot_id, data, ed25519)
            .await
    }

    async fn in_mini_app_of(
        &self,
        tenant: Uuid,
        bot_id: &str,
        data: &str,
        ed25519: bool,
    ) -> (StatusCode, Value) {
        let (status, _, body) = send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/telegram",
            &[],
            json!({
                "tenant_id": tenant, "bot_id": bot_id, "mini_app_init_data": data,
                "use_ed25519_third_party": ed25519
            }),
        )
        .await;
        (status, body)
    }

    fn first_bot(&self) -> (&str, &str) {
        (TELEGRAM_BOT_ID, self.env.telegram_token.expose_secret())
    }
}

#[tokio::test]
async fn one_person_has_one_account_on_the_site_and_in_every_mini_app() {
    let telegram = Telegram::start().await;
    let (status, site) = telegram.on_site(Some("70012345")).await;
    assert_eq!(status, StatusCode::OK, "{site}");
    let person = &site["person_id"];

    for (bot, ed25519) in [
        (telegram.first_bot(), false),
        (SECOND_BOT, false),
        (SECOND_BOT, true),
    ] {
        // A launch may be used once, so the next one needs another second.
        telegram.env.clock.advance(chrono::Duration::seconds(1));
        let data = telegram.launch(bot, "70012345");
        let (status, app) = telegram.in_mini_app(bot.0, &data, ed25519).await;
        assert_eq!(status, StatusCode::OK, "{app}");
        assert_eq!(&app["person_id"], person);
    }

    // The other way round: the Mini App first.
    let data = telegram.launch(telegram.first_bot(), "80012345");
    let (_, app) = telegram.in_mini_app(TELEGRAM_BOT_ID, &data, false).await;
    let (status, site) = telegram.on_site(Some("80012345")).await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["person_id"], app["person_id"]);
    assert_ne!(&site["person_id"], person);
}

#[tokio::test]
async fn the_same_number_on_the_test_servers_is_another_person() {
    let telegram = Telegram::start().await;
    let (_, site) = telegram.on_site(Some("70012345")).await;
    let data = telegram.launch(TEST_BOT, "70012345");
    let (status, tester) = telegram.in_mini_app(TEST_BOT.0, &data, false).await;
    assert_eq!(status, StatusCode::OK, "{tester}");
    assert_ne!(tester["person_id"], site["person_id"]);
}

#[tokio::test]
async fn a_launch_signs_in_once_however_it_is_written() {
    let telegram = Telegram::start().await;
    let data = telegram.launch(telegram.first_bot(), "70012345");
    let (status, _) = telegram.in_mini_app(TELEGRAM_BOT_ID, &data, false).await;
    assert_eq!(status, StatusCode::OK);

    let (rest, hash) = data.rsplit_once("&hash=").unwrap();
    let capitals = format!("{rest}&hash={}", hash.to_uppercase());
    for (case, data, ed25519) in [
        ("the same", data.as_str(), false),
        ("capitals in the hash", capitals.as_str(), false),
        ("the other signature", data.as_str(), true),
    ] {
        let (status, body) = telegram.in_mini_app(TELEGRAM_BOT_ID, data, ed25519).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(body["error"], "telegram_replay_detected", "{case}");
    }
}

#[tokio::test]
async fn telegram_that_does_not_name_the_person_signs_nobody_in() {
    let telegram = Telegram::start().await;
    let (status, _, body) = telegram.start_on_site(&["openid"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "oauth_error");

    for id in [None, Some("1234123412341234123")] {
        let (status, body) = telegram.on_site(id).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "oauth_verification_failed");
    }
}

/// The person is the same at every organization, so a launch seen at one must not open another.
#[tokio::test]
async fn a_launch_is_used_up_for_every_organization() {
    let telegram = Telegram::start().await;
    let second = telegram.env.tenant("tenant-b").await;
    telegram.env.pg.set_self_signup(second, true).await.unwrap();
    let data = telegram.launch(telegram.first_bot(), "70012345");
    let (status, first) = telegram.in_mini_app(TELEGRAM_BOT_ID, &data, false).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, body) = telegram
        .in_mini_app_of(second, TELEGRAM_BOT_ID, &data, false)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "telegram_replay_detected");

    telegram.env.clock.advance(chrono::Duration::seconds(1));
    let data = telegram.launch(telegram.first_bot(), "70012345");
    let (status, joined) = telegram
        .in_mini_app_of(second, TELEGRAM_BOT_ID, &data, false)
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["person_id"], first["person_id"]);
}
