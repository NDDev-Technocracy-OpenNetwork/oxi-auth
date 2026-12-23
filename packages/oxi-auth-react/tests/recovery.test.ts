import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { AuthClient, RecoveryController } from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

describe("RecoveryController", () => {
  test("completes request -> verify (with recent_additions) -> password reset with remove_recent", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/email-otp/start": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.purpose, "account_recovery");
        return {
          body: { challenge_id: "rec-ch-1", mfa_credit: false, expires_in_secs: 600 },
        };
      },
      "POST /v1/auth/email-otp/verify": () => ({
        body: {
          verified: true,
          purpose: "account_recovery",
          satisfies_mfa: false,
          recovery_token: "rec-tok-1",
          recent_additions: [
            {
              kind: "contact",
              contact_kind: "email",
              masked: "e***@***.org",
              added_at: "2026-12-20T10:00:00Z",
            },
            { kind: "totp", added_at: "2026-12-21T10:00:00Z" },
          ],
        },
      }),
      "POST /v1/auth/recovery/password": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.recovery_token, "rec-tok-1");
        assert.equal(body.remove_recent, true);
        return { status: 204 };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RecoveryController({ client, tenantId: "tenant-1" });

    await flow.requestCode("alice@example.org", "ru");
    assert.equal(flow.getSnapshot().phase, "verify_code");

    await flow.verifyCode("12345678");
    assert.equal(flow.getSnapshot().phase, "set_password");
    assert.equal(flow.getSnapshot().recentAdditions.length, 2);
    assert.equal(flow.getSnapshot().removeRecent, false);

    flow.setRemoveRecent(true);
    assert.equal(flow.getSnapshot().removeRecent, true);

    const ok = await flow.submitNewPassword("fresh-long-passphrase-2026!");
    assert.equal(ok, true);
    assert.equal(flow.getSnapshot().phase, "completed");
    assert.equal(flow.getSnapshot().removedRecent, true);
  });

  test("transitions to awaiting_org_confirmation on recovery_pending and supports cancel-removal", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/email-otp/verify": () => ({
        body: {
          verified: true,
          purpose: "account_recovery",
          satisfies_mfa: false,
          recovery_token: "rec-tok-2",
        },
      }),
      "POST /v1/auth/recovery/password": () => ({
        status: 403,
        body: { error: "recovery_pending", message: "org confirmation required" },
      }),
      "POST /v1/auth/contacts/c-1/cancel-removal": () => ({ status: 204 }),
      "POST /v1/auth/sign-in-methods/external/ext-1/cancel-removal": () => ({ status: 204 }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RecoveryController({ client, tenantId: "tenant-1" });

    flow.resumeWithChallenge("rec-ch-assisted", 600);
    await flow.verifyCode("87654321");
    await flow.submitNewPassword("new-strong-password-2026!");
    assert.equal(flow.getSnapshot().phase, "awaiting_org_confirmation");
    assert.equal(flow.getSnapshot().error?.code, "recovery_pending");

    assert.equal(await flow.cancelContactRemoval("c-1"), true);
    assert.equal(await flow.cancelExternalAccountRemoval("ext-1"), true);
    assert.deepEqual(flow.getSnapshot().cancelledRemovalIds, ["c-1", "ext-1"]);
  });

  test("surfaces rate_limited error with retryAfterSecs cleanly", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/email-otp/start": () => ({
        status: 429,
        headers: { "retry-after": "120" },
        body: { error: "rate_limited", message: "slow down" },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RecoveryController({ client, tenantId: "tenant-1" });
    await flow.requestCode("alice@example.org");
    assert.deepEqual(flow.getSnapshot().error, {
      code: "rate_limited",
      status: 429,
      retryAfterSecs: 120,
    });
  });
});
