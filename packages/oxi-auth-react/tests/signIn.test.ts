import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { AuthClient, type LoginResponse, SignInController } from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

const SAMPLE_SESSION: LoginResponse = {
  access_token: "at.jwt.token",
  token_type: "Bearer",
  expires_in_secs: 900,
  session_id: "sess-1",
  tenant_id: "tenant-1",
  place_id: "place-1",
  membership_id: "mem-1",
  person_id: "person-1",
  password_change_advised: true,
};

describe("SignInController", () => {
  test("loads sign-in methods, completes password + email second step, and notifies callback", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/sign-in/methods": () => ({
        body: {
          ways: ["email_code", "password", "passkey", "external", "own"],
          addresses: ["email", "phone"],
          remember_days: 30,
          remember_by_default: true,
          oauth_providers: ["google", "github"],
          telegram_bots: ["bot-1"],
        },
      }),
      "POST /v1/auth/login": () => ({
        status: 202,
        body: {
          mfa_required: true,
          mfa_challenge_id: "mfa-1",
          methods: ["totp", "recovery_code", "email_code"],
          expires_in_secs: 300,
          tenant_id: "tenant-1",
          person_id: "person-1",
          password_change_advised: true,
        },
      }),
      "POST /v1/auth/mfa/email/start": () => ({
        body: { email_challenge_id: "mfa-email-1", expires_in_secs: 600 },
      }),
      "POST /v1/auth/mfa/complete": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.mfa_challenge_id, "mfa-1");
        assert.equal(body.email_challenge_id, "mfa-email-1");
        assert.equal(body.email_code, "12345678");
        return { body: SAMPLE_SESSION };
      },
    });

    const capturedSessions: LoginResponse[] = [];
    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({
      client,
      tenantId: "tenant-1",
      onAuthenticated: (s) => {
        capturedSessions.push(s);
      },
    });

    await flow.loadMethods();
    assert.equal(flow.getSnapshot().phase, "identify");
    assert.equal(flow.getSnapshot().selectedWay, "email_code");
    assert.equal(flow.getSnapshot().rememberDevice, true);

    flow.selectWay("password");
    assert.equal(flow.getSnapshot().selectedWay, "password");

    await flow.submitPassword("alice@example.org", "secret");
    assert.equal(flow.getSnapshot().phase, "second_step");
    assert.equal(flow.getSnapshot().passwordChangeAdvised, true);

    await flow.startSecondStepEmail("ru");
    assert.equal(flow.getSnapshot().mfaEmailChallenge?.email_challenge_id, "mfa-email-1");

    await flow.submitSecondStep({ emailCode: "12345678" });
    assert.equal(flow.getSnapshot().phase, "authenticated");
    assert.equal(flow.getSnapshot().session?.session_id, "sess-1");
    assert.deepEqual(capturedSessions, [SAMPLE_SESSION]);
  });

  test("handles own-name ticket sign-in (/v1/auth/own/{way}/start -> /v1/auth/login/code)", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/own/member_card/start": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.name, "CARD-42");
        return {
          body: {
            challenge_id: "own-ch-1",
            expires_in_secs: 600,
            masked_email: "a***@***.example",
          },
        };
      },
      "POST /v1/auth/login/code": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.challenge_id, "own-ch-1");
        assert.equal(body.code, "87654321");
        return { body: SAMPLE_SESSION };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });

    await flow.startOwnName("member_card", "CARD-42", "kk");
    assert.equal(flow.getSnapshot().phase, "code_sent");
    assert.equal(flow.getSnapshot().codeChallenge?.maskedEmail, "a***@***.example");
    assert.equal(flow.getSnapshot().codeChallenge?.way, "member_card");

    await flow.submitCode("87654321");
    assert.equal(flow.getSnapshot().phase, "authenticated");
  });

  test("handles mandatory MFA enrollment with scoped enrollment_token", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/login": () => ({
        status: 202,
        body: {
          mfa_enrollment_required: true,
          enrollment_token: "enroll.jwt.token",
          token_type: "Bearer",
          expires_in_secs: 600,
          allowed_methods: ["totp", "passkey"],
          session_id: "enroll-sid",
          tenant_id: "tenant-1",
          person_id: "person-1",
        },
      }),
      "POST /v1/auth/totp/enroll": (req) => {
        assert.equal(req.headers.authorization, "Bearer enroll.jwt.token");
        return {
          body: {
            enrollment_id: "totp-enr-1",
            otpauth_uri: "otpauth://totp/oxi",
            secret_base32: "JBSWY3DPEHPK3PXP",
            recovery_codes: ["aaaa-bbbb"],
            expires_at: "2026-12-22T23:00:00Z",
          },
        };
      },
      "POST /v1/auth/totp/confirm": (req) => {
        assert.equal(req.headers.authorization, "Bearer enroll.jwt.token");
        return {
          body: {
            verified: true,
            accepted_step: 42,
            credential_version: 1,
            session: SAMPLE_SESSION,
          },
        };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });

    await flow.submitPassword("alice@example.org", "secret");
    assert.equal(flow.getSnapshot().phase, "mfa_enrollment_required");

    await flow.beginTotpEnrollment();
    assert.equal(flow.getSnapshot().totpEnrollment?.enrollment_id, "totp-enr-1");

    await flow.confirmTotpEnrollment("654321");
    assert.equal(flow.getSnapshot().phase, "authenticated");
  });

  test("handles screen PIN lock, wrong PIN attempts counter, unlock, trusted place, and recovery_pending", async () => {
    let unlockAttempt = 0;
    server = await startMockAuthServer({
      "POST /v1/auth/login": (req) => {
        const body = req.body as { identifier: string };
        if (body.identifier === "outside") {
          return {
            status: 403,
            body: { error: "not_from_trusted_place", message: "trusted place required" },
          };
        }
        if (body.identifier === "pending") {
          return {
            status: 403,
            body: { error: "recovery_pending", message: "wait for org" },
          };
        }
        return {
          status: 423,
          body: { error: "session_locked", message: "locked" },
        };
      },
      "POST /v1/auth/screen-pin/unlock": () => {
        unlockAttempt += 1;
        if (unlockAttempt === 1) {
          return {
            status: 401,
            body: { error: "wrong_screen_pin", message: "wrong PIN, attempts left: 2" },
          };
        }
        if (unlockAttempt === 2) {
          return { status: 204 };
        }
        return {
          status: 409,
          body: { error: "session_not_locked", message: "the screen is not locked" },
        };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });

    await flow.submitPassword("outside", "pw");
    assert.equal(flow.getSnapshot().phase, "trusted_place_blocked");
    assert.equal(flow.getSnapshot().error?.code, "not_from_trusted_place");

    flow.backToIdentify();
    await flow.submitPassword("pending", "pw");
    assert.equal(flow.getSnapshot().phase, "recovery_pending");

    flow.backToIdentify();
    await flow.submitPassword("locked", "pw");
    assert.equal(flow.getSnapshot().phase, "screen_locked");

    assert.equal(await flow.unlockScreen("000000"), false);
    assert.equal(flow.getSnapshot().phase, "screen_locked");
    assert.equal(flow.getSnapshot().pinAttemptsLeft, 2);

    assert.equal(await flow.unlockScreen("294718"), true);
    assert.equal(flow.getSnapshot().screenUnlocked, true);
    assert.equal(flow.getSnapshot().pinAttemptsLeft, null);

    // Repeated / concurrent unlock returning 409 session_not_locked keeps the session unlocked.
    assert.equal(await flow.unlockScreen("294718"), true);
    assert.equal(flow.getSnapshot().screenUnlocked, true);
  });

  test("handles passkey and external OAuth flows", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/passkeys/auth/start": () => ({
        body: { challenge_id: "pk-1", options: { challenge: "abc" } },
      }),
      "POST /v1/auth/passkeys/auth/finish": () => ({
        body: SAMPLE_SESSION,
      }),
      "POST /v1/auth/oauth/start": () => ({
        body: { authorization_url: "https://idp.example/auth", state: "st-1" },
      }),
      "POST /v1/auth/oauth/callback": () => ({
        body: SAMPLE_SESSION,
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });

    await flow.startPasskey("alice@example.org");
    assert.equal(flow.getSnapshot().phase, "passkey_pending");
    await flow.finishPasskey({ id: "cred-1" });
    assert.equal(flow.getSnapshot().phase, "authenticated");

    flow.backToIdentify();
    await flow.startOAuth("google", "https://app.example/cb", ["openid"]);
    assert.equal(flow.getSnapshot().phase, "oauth_redirect");
    assert.equal(flow.getSnapshot().oauthRedirect?.authorizationUrl, "https://idp.example/auth");
    await flow.completeOAuthCallback("code-1", "st-1", "https://app.example/cb");
    assert.equal(flow.getSnapshot().phase, "authenticated");
  });

  test("phone code sign-in relies on server default login purpose", async () => {
    const examplePhone = "+12025550123";
    server = await startMockAuthServer({
      "POST /v1/auth/phone-code/start": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.phone, examplePhone);
        assert.equal("purpose" in body, false);
        return { body: { challenge_id: "potp-1", mfa_credit: false, expires_in_secs: 600 } };
      },
      "POST /v1/auth/phone-code/verify": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.challenge_id, "potp-1");
        assert.equal("purpose" in body, false);
        return { body: SAMPLE_SESSION };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });
    await flow.startPhoneCode(examplePhone);
    assert.equal(flow.getSnapshot().phase, "code_sent");
    await flow.submitCode("12345678");
    assert.equal(flow.getSnapshot().phase, "authenticated");
  });

  test("resets to identify and clears stale challenge on invalid_mfa_challenge", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/login": () => ({
        status: 202,
        body: {
          mfa_required: true,
          mfa_challenge_id: "mfa-expired",
          methods: ["totp", "recovery_code"],
          expires_in_secs: 300,
          tenant_id: "tenant-1",
          person_id: "person-1",
        },
      }),
      "POST /v1/auth/mfa/complete": () => ({
        status: 401,
        body: { error: "invalid_mfa_challenge", message: "MFA challenge is invalid or expired" },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });
    await flow.submitPassword("alice@example.org", "secret");
    assert.equal(flow.getSnapshot().phase, "second_step");

    const result = await flow.submitSecondStep({ code: "123456" });
    assert.equal(result, null);
    assert.equal(flow.getSnapshot().phase, "identify");
    assert.equal(flow.getSnapshot().mfaChallenge, null);
    assert.equal(flow.getSnapshot().mfaEmailChallenge, null);
    assert.equal(flow.getSnapshot().error?.code, "invalid_mfa_challenge");
  });

  test("keeps screen_locked and tracks attemptsLeft and retryAfterSecs on v0.2.1 screen_pin_warning and screen_pin_paused", async () => {
    let attempt = 0;
    server = await startMockAuthServer({
      "POST /v1/auth/screen-pin/unlock": () => {
        attempt += 1;
        if (attempt === 1) {
          return {
            status: 401,
            body: {
              error: "screen_pin_warning",
              message: "wrong PIN, warning: attempts left: 2",
            },
          };
        }
        return {
          status: 429,
          headers: { "retry-after": "45" },
          body: {
            error: "screen_pin_paused",
            message: "too many wrong PINs; retry after 45s (attempts left: 1)",
          },
        };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new SignInController({ client, tenantId: "tenant-1" });
    flow.enterScreenLocked();

    assert.equal(await flow.unlockScreen("000000"), false);
    assert.equal(flow.getSnapshot().phase, "screen_locked");
    assert.equal(flow.getSnapshot().error?.code, "screen_pin_warning");
    assert.equal(flow.getSnapshot().pinAttemptsLeft, 2);

    assert.equal(await flow.unlockScreen("000000"), false);
    assert.equal(flow.getSnapshot().phase, "screen_locked");
    assert.equal(flow.getSnapshot().error?.code, "screen_pin_paused");
    assert.equal(flow.getSnapshot().pinAttemptsLeft, 1);
    assert.equal(flow.getSnapshot().error?.retryAfterSecs, 45);
  });
});
