import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { AuthApiError, AuthClient, parseAttemptsLeft, parseRetryAfter } from "../src/index.ts";
import { LOCALE_EXAMPLES } from "./locales.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

describe("AuthClient", () => {
  test("preserves the base path and removes only trailing slashes", async () => {
    const urls: string[] = [];
    for (const baseUrl of ["https://app.example/a//b///", "https://app.example/a//b", "///"]) {
      const client = new AuthClient({
        baseUrl,
        fetch: async (input) => {
          urls.push(String(input));
          return Response.json({});
        },
      });
      await client.getMe();
    }
    assert.deepEqual(urls, [
      "https://app.example/a//b/v1/auth/me",
      "https://app.example/a//b/v1/auth/me",
      "/v1/auth/me",
    ]);
  });

  test("reads a final decimal count while giving structured and labelled counts priority", () => {
    assert.equal(parseAttemptsLeft({ attempts_left: 0, message: "remaining 9" }), 0);
    assert.equal(parseAttemptsLeft({ message: "attempts left: 2, retry in 30" }), 2);
    assert.equal(parseAttemptsLeft({ message: "remaining 0012 \n" }), 12);
    assert.equal(parseAttemptsLeft({ message: "0" }), 0);
    for (const message of ["", "  ", "remaining", "15 attempts", "99.", "9".repeat(400)]) {
      assert.equal(parseAttemptsLeft({ message }), undefined);
    }
  });

  test("sends credentials include, bearer token, tenant header, device mark (including empty first-request header), and trusted computer header", async () => {
    const seenCredentials: Array<RequestCredentials | undefined> = [];
    const receivedMarks: string[] = [];
    let currentMark = "";
    server = await startMockAuthServer({
      "GET /v1/auth/me": () => ({
        status: 200,
        headers: { "x-oxi-device": "fresh-device-mark" },
        body: {
          principal_kind: "interactive",
          subject: "p-1",
          tenant_id: "t-1",
          scopes: [],
          amr: ["pwd"],
          session_id: "s-1",
          auth_method: "bearer",
          person: {
            person_id: "p-1",
            membership_id: "m-1",
            place_id: "place-1",
            display_name: "Alice",
            locale: "ru",
            screen_locked: false,
          },
        },
      }),
    });

    const client = new AuthClient({
      baseUrl: `${server.baseUrl}/`,
      getAccessToken: () => "tok-123",
      getTenantId: () => "t-1",
      getDeviceMark: () => currentMark,
      onDeviceMark: (mark) => {
        currentMark = mark;
        receivedMarks.push(mark);
      },
      getTrustedComputerToken: () => "oxi_tc_secret",
      fetch: (input, init) => {
        seenCredentials.push(init?.credentials);
        return globalThis.fetch(input, init);
      },
    });

    const me = await client.getMe();
    assert.equal(me.subject, "p-1");
    assert.equal(me.person?.screen_locked, false);
    assert.deepEqual(seenCredentials, ["include"]);
    assert.equal(server.requests[0]?.headers.authorization, "Bearer tok-123");
    assert.equal(server.requests[0]?.headers["x-tenant-id"], "t-1");
    assert.equal(server.requests[0]?.headers["x-oxi-device"], "");
    assert.equal(server.requests[0]?.headers["x-oxi-computer"], "oxi_tc_secret");
    assert.deepEqual(receivedMarks, ["fresh-device-mark"]);
    assert.equal(currentMark, "fresh-device-mark");
  });

  test("parses 429/503 Retry-After, 403/401/409/423 codes, and wrong_screen_pin attempts_left", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/login": (req) => {
        const payload = req.body as { identifier: string };
        if (payload.identifier === "rate") {
          return {
            status: 429,
            headers: { "retry-after": "37" },
            body: { error: "rate_limited", message: "rate limited" },
          };
        }
        if (payload.identifier === "queue") {
          return {
            status: 503,
            headers: { "retry-after": "5" },
            body: { error: "password_queue_full", message: "try again soon" },
          };
        }
        if (payload.identifier === "step_up") {
          return {
            status: 403,
            body: { error: "step_up_required", message: "step up" },
          };
        }
        if (payload.identifier === "pending") {
          return {
            status: 403,
            body: { error: "recovery_pending", message: "pending" },
          };
        }
        if (payload.identifier === "second_locked") {
          return {
            status: 403,
            body: { error: "second_factor_locked", message: "too many wrong codes" },
          };
        }
        if (payload.identifier === "proof") {
          return {
            status: 401,
            body: { error: "address_not_proved", message: "proof" },
          };
        }
        return {
          status: 423,
          body: { error: "session_locked", message: "locked" },
        };
      },
      "POST /v1/auth/screen-pin/lock": () => ({ status: 204 }),
      "POST /v1/auth/screen-pin/unlock": () => ({
        status: 401,
        body: { error: "wrong_screen_pin", message: "wrong PIN, attempts left: 3" },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "rate", password: "x" }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.isRateLimited(), true);
        assert.equal(err.retryAfterSecs, 37);
        assert.equal(err.message, "rate_limited");
        return true;
      },
    );

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "queue", password: "x" }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.status, 503);
        assert.equal(err.code, "password_queue_full");
        assert.equal(err.retryAfterSecs, 5);
        return true;
      },
    );

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "step_up", password: "x" }),
      (err: unknown) => err instanceof AuthApiError && err.isStepUpRequired(),
    );

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "pending", password: "x" }),
      (err: unknown) => err instanceof AuthApiError && err.isRecoveryPending(),
    );

    await assert.rejects(
      () =>
        client.loginWithPassword({ tenant_id: "t-1", identifier: "second_locked", password: "x" }),
      (err: unknown) => err instanceof AuthApiError && err.isSecondFactorLocked(),
    );

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "proof", password: "x" }),
      (err: unknown) => err instanceof AuthApiError && err.isAddressProofRequired(),
    );

    await assert.rejects(
      () => client.loginWithPassword({ tenant_id: "t-1", identifier: "locked", password: "x" }),
      (err: unknown) => err instanceof AuthApiError && err.isSessionLocked(),
    );

    await client.lockScreen();

    await assert.rejects(
      () => client.unlockScreen({ pin: "000000" }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.isWrongScreenPin(), true);
        assert.equal(err.attemptsLeft, 3);
        return true;
      },
    );
  });

  test("distinguishes 204 removed and 202 scheduled leaves_at", async () => {
    server = await startMockAuthServer({
      "DELETE /v1/auth/contacts/c-now": () => ({ status: 204 }),
      "DELETE /v1/auth/contacts/c-wait": () => ({
        status: 202,
        body: { leaves_at: "2026-12-29T12:00:00Z" },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    assert.deepEqual(await client.removeContact("c-now"), { status: "removed" });
    assert.deepEqual(await client.removeContact("c-wait"), {
      status: "scheduled",
      leavesAt: "2026-12-29T12:00:00Z",
    });
  });

  test("parses HTTP-date Retry-After headers", () => {
    const now = Date.UTC(2026, 11, 22, 12, 0, 0);
    const future = new Date(now + 12_000).toUTCString();
    assert.equal(parseRetryAfter(future, now), 12);
    assert.equal(parseRetryAfter(future, now + 400), 12);
    assert.equal(parseRetryAfter("0", now), 0);
    assert.equal(parseRetryAfter("invalid", now), undefined);
  });

  test("matches Rust paths and DTO fields for Telegram, TOTP recovery, OAuth suggested_name, invitation MFA, and privacy/erasure", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/oauth/telegram": () => ({
        status: 200,
        body: {
          access_token: "tg-at",
          token_type: "Bearer",
          expires_in_secs: 900,
          session_id: "s-tg",
          tenant_id: "t-1",
          place_id: "p-1",
          membership_id: "m-1",
          person_id: "u-1",
        },
      }),
      "POST /v1/auth/oauth/callback": () => ({
        status: 200,
        body: {
          access_token: "apple-at",
          token_type: "Bearer",
          expires_in_secs: 900,
          session_id: "s-apple",
          tenant_id: "t-1",
          place_id: "p-1",
          membership_id: "m-1",
          person_id: "u-1",
          suggested_name: { given_name: "Alice", family_name: "Kim" },
        },
      }),
      "POST /v1/auth/totp/recovery": () => ({
        status: 200,
        body: { verified: true, remaining_recovery_codes: 9 },
      }),
      "POST /v1/auth/invitations/accept": () => ({
        status: 202,
        body: {
          mfa_required: true,
          mfa_challenge_id: "mfa-inv-1",
          methods: ["totp", "pwd"],
          expires_in_secs: 300,
          tenant_id: "t-1",
          person_id: "u-1",
        },
      }),
      "POST /v1/auth/privacy/erasure": () => ({
        status: 202,
        body: {
          erasure_id: "er-1",
          stage: "can_come_back",
          asked_at: "2026-12-22T23:00:00Z",
          until: "2026-12-23T23:00:00Z",
        },
      }),
      "GET /v1/auth/privacy/erasure/er-1": () => ({
        status: 200,
        body: {
          erasure_id: "er-1",
          stage: "can_come_back",
          asked_at: "2026-12-22T23:00:00Z",
          until: "2026-12-23T23:00:00Z",
        },
      }),
      "POST /v1/auth/privacy/erasure/er-1/cancel": () => ({
        status: 200,
        body: {
          erasure_id: "er-1",
          stage: "came_back",
          asked_at: "2026-12-22T23:00:00Z",
        },
      }),
      "GET /v1/auth/privacy/export": () => ({
        status: 200,
        body: {
          exported_at: "2026-12-22T23:10:00Z",
          profile: {
            person_id: "u-1",
            status: "active",
            created_at: "2026-12-01T10:00:00Z",
          },
          contacts: [],
          memberships: [],
          consents: [],
          sessions: [],
          external_identities: [],
          passkeys: [],
        },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });

    const tg = await client.authenticateTelegram({
      tenant_id: "t-1",
      bot_id: "bot-1",
      mini_app_init_data: "query_id=1",
    });
    assert.equal(tg.kind, "authenticated");
    assert.equal(server.requests[0]?.path, "/v1/auth/oauth/telegram");

    const oauth = await client.completeOAuthCallback({
      state: "st-1",
      code: "c-1",
      redirect_uri: "https://app.example/cb",
    });
    assert.equal(oauth.kind, "authenticated");
    if (oauth.kind === "authenticated") {
      assert.deepEqual(oauth.session.suggested_name, {
        given_name: "Alice",
        family_name: "Kim",
      });
    }

    const rec = await client.verifyRecoveryCode({ recovery_code: "abcd-efgh" });
    assert.equal(rec.remaining_recovery_codes, 9);

    const inv = await client.acceptInvitation({ tenant_id: "t-1", token: "inv-tok" });
    assert.equal(inv.kind, "mfa_challenge");
    if (inv.kind === "mfa_challenge") {
      assert.deepEqual(inv.challenge.methods, ["totp", "pwd"]);
    }

    const erased = await client.requestErasure({ jurisdiction: "kz_law_94v_art18" });
    assert.equal(erased.stage, "can_come_back");
    const status = await client.getErasureStatus("er-1");
    assert.equal(status.erasure_id, "er-1");
    const cancelled = await client.cancelErasure("er-1", {});
    assert.equal(cancelled.stage, "came_back");
    const exported = await client.exportPersonalData();
    assert.equal(exported.profile.person_id, "u-1");
  });

  test("covers all six 0.2.0 record merge and separation routes with fingerprint, confirmations, and second_access_token", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/merges/plan": () => ({
        status: 200,
        body: {
          kept: "p-kept",
          gone: "p-gone",
          status: "needs_confirmation",
          fingerprint: "fp-merge-1",
          confirmation_needed: "gone",
          entrances_moved: 2,
          left_behind: ["ext-1"],
          organizations: ["org-1"],
          other_organizations: 1,
          narrowed: [
            {
              record: "p-gone",
              organization: "org-1",
              place: "place-1",
              permissions: ["books.write"],
            },
          ],
        },
      }),
      "POST /v1/auth/merges/confirmation": () => ({
        status: 200,
        body: {
          challenge_id: "mconf_abc123",
          expires_in_secs: 600,
        },
      }),
      "GET /v1/auth/merges": () => ({
        status: 200,
        body: {
          merges: [
            {
              id: "merge-1",
              number: 42,
              kept: "p-kept",
              gone: "p-gone",
              merged_at: "2026-12-23T04:00:00Z",
              undo_until: "2027-01-22T04:00:00Z",
            },
          ],
        },
      }),
      "POST /v1/auth/merges": () => ({
        status: 200,
        body: {
          id: "merge-1",
          number: 42,
          kept: "p-kept",
          gone: "p-gone",
          merged_at: "2026-12-23T04:00:00Z",
          undo_until: "2027-01-22T04:00:00Z",
          organizations: ["org-1"],
          other_organizations: 1,
        },
      }),
      "POST /v1/auth/merges/merge-1/separation/plan": () => ({
        status: 200,
        body: {
          merge_id: "merge-1",
          fingerprint: "fp-sep-1",
          gone_cannot_sign_in: false,
          organizations: ["org-1"],
          other_organizations: 0,
          stayed: [
            {
              row: "contact",
              id: "c-1",
              organization: "org-1",
              reason: "reused_on_kept",
            },
          ],
          denies_copied: 1,
          rows_revoked: 2,
        },
      }),
      "POST /v1/auth/merges/merge-1/separation": () => ({
        status: 200,
        body: {
          merge_id: "merge-1",
          kept: "p-kept",
          gone: "p-gone",
          separated_at: "2026-12-23T04:10:00Z",
          organizations: ["org-1"],
          other_organizations: 0,
        },
      }),
    });

    const client = new AuthClient({
      baseUrl: server.baseUrl,
      getAccessToken: () => "tok-primary",
    });

    const plan = await client.planMerge({
      kept: "p-kept",
      gone: "p-gone",
      second_access_token: "tok-second",
    });
    assert.equal(plan.fingerprint, "fp-merge-1");
    assert.equal(plan.confirmation_needed, "gone");
    assert.equal(plan.entrances_moved, 2);
    assert.equal(plan.narrowed[0]?.permissions[0], "books.write");
    assert.deepEqual(server.requests[0]?.body, {
      kept: "p-kept",
      gone: "p-gone",
      second_access_token: "tok-second",
    });

    const confirm = await client.requestMergeConfirmation({
      kept: "p-kept",
      gone: "p-gone",
      record: "p-gone",
      fingerprint: plan.fingerprint,
      second_access_token: "tok-second",
      language: "ru",
    });
    assert.equal(confirm.challenge_id, "mconf_abc123");
    assert.equal(confirm.expires_in_secs, 600);
    assert.deepEqual(server.requests[1]?.body, {
      kept: "p-kept",
      gone: "p-gone",
      record: "p-gone",
      fingerprint: "fp-merge-1",
      second_access_token: "tok-second",
      language: "ru",
    });

    const merged = await client.executeMerge({
      kept: "p-kept",
      gone: "p-gone",
      fingerprint: plan.fingerprint,
      second_access_token: "tok-second",
      confirmations: [{ challenge_id: confirm.challenge_id, code: "123456" }],
    });
    assert.equal(merged.id, "merge-1");
    assert.equal(merged.number, 42);
    assert.deepEqual(server.requests[2]?.body, {
      kept: "p-kept",
      gone: "p-gone",
      fingerprint: "fp-merge-1",
      second_access_token: "tok-second",
      confirmations: [{ challenge_id: "mconf_abc123", code: "123456" }],
    });

    const history = await client.listMerges({ person: "p-kept" });
    assert.equal(history.merges.length, 1);
    assert.equal(history.merges[0]?.id, "merge-1");
    assert.equal(server.requests[3]?.path, "/v1/auth/merges");
    assert.deepEqual(server.requests[3]?.query, { person: "p-kept" });

    const sepPlan = await client.planSeparation("merge-1");
    assert.equal(sepPlan.fingerprint, "fp-sep-1");
    assert.equal(sepPlan.stayed[0]?.row, "contact");
    assert.equal(server.requests[4]?.path, "/v1/auth/merges/merge-1/separation/plan");
    assert.equal(server.requests[4]?.body, null);

    const separated = await client.executeSeparation("merge-1", {
      fingerprint: sepPlan.fingerprint,
    });
    assert.equal(separated.merge_id, "merge-1");
    assert.equal(separated.gone, "p-gone");
    assert.deepEqual(server.requests[5]?.body, { fingerprint: "fp-sep-1" });
  });

  test("parses v0.2.1 screen_pin_warning, screen_pin_paused (Retry-After + attempts_left), and existing_account", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/screen-pin/unlock": (req) => {
        const body = req.body as { pin: string };
        if (body.pin === "111111") {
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
          headers: { "retry-after": "30" },
          body: {
            error: "screen_pin_paused",
            message: "too many wrong PINs; retry after 30s (attempts left: 5)",
          },
        };
      },
      "POST /v1/auth/email-otp/start": () => ({
        status: 409,
        body: {
          error: "existing_account",
          message: "this address already belongs to an existing account; sign in instead",
        },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });

    await assert.rejects(
      () => client.unlockScreen({ pin: "111111" }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.status, 401);
        assert.equal(err.isScreenPinWarning(), true);
        assert.equal(err.isScreenPinFailure(), true);
        assert.equal(err.attemptsLeft, 2);
        return true;
      },
    );

    await assert.rejects(
      () => client.unlockScreen({ pin: "222222" }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.status, 429);
        assert.equal(err.isScreenPinPaused(), true);
        assert.equal(err.isScreenPinFailure(), true);
        assert.equal(err.retryAfterSecs, 30);
        assert.equal(err.attemptsLeft, 5);
        return true;
      },
    );

    await assert.rejects(
      () =>
        client.startEmailOtp({
          tenant_id: "t-1",
          email: "alice@example.org",
          purpose: "address_validation",
        }),
      (err: unknown) => {
        assert.ok(err instanceof AuthApiError);
        assert.equal(err.status, 409);
        assert.equal(err.isExistingAccount(), true);
        return true;
      },
    );
  });

  test("rejects invalid, non-ASCII, and CRLF locale tags with typed AuthApiError invalid_config instead of raw TypeError", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/sign-in/methods": () => ({
        body: {
          ways: ["password"],
          addresses: ["email"],
          remember_by_default: false,
          oauth_providers: [],
          telegram_bots: [],
        },
      }),
      "POST /v1/auth/email-otp/start": () => ({
        body: { challenge_id: "otp-1", mfa_credit: false, expires_in_secs: 600 },
      }),
    });

    const isInvalidConfig = (err: unknown): boolean =>
      err instanceof AuthApiError && err.code === "invalid_config" && err.status === 0;

    for (const bad of [
      "",
      "en-",
      "en-US,en;q=0.9",
      LOCALE_EXAMPLES.invalidLocale,
      LOCALE_EXAMPLES.invalidLocaleVariant,
      "en\r\nX-Injected: 1",
    ]) {
      assert.throws(
        () => new AuthClient({ baseUrl: server?.baseUrl ?? "", locale: bad }),
        isInvalidConfig,
      );
    }

    let dynamicLocale: string | null | undefined = LOCALE_EXAMPLES.invalidLocale;
    const dynamicClient = new AuthClient({
      baseUrl: server.baseUrl,
      getLocale: () => dynamicLocale,
    });
    assert.throws(() => dynamicClient.getActiveLocale(), isInvalidConfig);
    await assert.rejects(() => dynamicClient.getSignInMethods(), isInvalidConfig);
    await assert.rejects(
      () =>
        dynamicClient.startEmailOtp({
          tenant_id: "t-1",
          email: "alice@example.org",
          purpose: "sign_in",
        }),
      isInvalidConfig,
    );

    dynamicLocale = "en\r\nX-Test: 1";
    await assert.rejects(() => dynamicClient.getSignInMethods(), isInvalidConfig);

    dynamicLocale = null;
    assert.equal(dynamicClient.getActiveLocale(), undefined);
    await assert.rejects(
      () => dynamicClient.getSignInMethods({ locale: LOCALE_EXAMPLES.invalidLocaleVariant }),
      isInvalidConfig,
    );
    await assert.rejects(
      () =>
        dynamicClient.startEmailOtp(
          { tenant_id: "t-1", email: "alice@example.org", purpose: "sign_in" },
          { locale: "en\r\n" },
        ),
      isInvalidConfig,
    );
    assert.equal(server.requests.length, 0);
  });
});
