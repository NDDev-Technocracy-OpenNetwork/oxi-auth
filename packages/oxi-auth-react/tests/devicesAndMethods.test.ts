import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { AuthClient, DevicesAndMethodsController } from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

describe("DevicesAndMethodsController", () => {
  test("loads sessions, screen PIN, contacts, and methods; handles 202 leaves_at and cancel-removal", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/sessions": () => ({
        body: {
          sessions: [
            {
              session_id: "s-current",
              is_current: true,
              tenant_id: "t-1",
              place_id: "p-1",
              place_name: "HQ",
              site: "https://app.example",
              client: "browser",
              device_name: "Firefox, Linux",
              signed_in_at: "2026-12-20T10:00:00Z",
              last_seen_at: "2026-12-22T20:00:00Z",
              expires_at: "2027-01-20T10:00:00Z",
              is_locked: false,
            },
            {
              session_id: "s-phone",
              is_current: false,
              tenant_id: "t-1",
              place_id: "p-1",
              place_name: "HQ",
              site: "https://app.example",
              client: "app",
              device_name: "iPhone",
              signed_in_at: "2026-12-21T10:00:00Z",
              last_seen_at: "2026-12-22T18:00:00Z",
              expires_at: "2027-01-21T10:00:00Z",
              is_locked: false,
            },
          ],
        },
      }),
      "GET /v1/auth/screen-pin": () => ({ body: { is_set: false, digits: 6 } }),
      "GET /v1/auth/contacts": () => ({
        body: [
          {
            id: "c-1",
            kind: "email",
            value: "alice@example.org",
            in_full: true,
            proved: true,
            primary: true,
          },
          {
            id: "c-2",
            kind: "email",
            value: "backup@example.org",
            in_full: true,
            proved: true,
            primary: false,
          },
        ],
      }),
      "GET /v1/auth/sign-in-methods": () => ({
        body: {
          external_accounts: [
            {
              id: "ext-1",
              provider: "google",
              issuer: "https://accounts.google.com",
              linked_at: "2026-12-01T10:00:00Z",
            },
          ],
          passkeys: [
            {
              id: "pk-1",
              label: "YubiKey",
              backup_eligible: false,
              backup_state: false,
              created_at: "2026-12-01T10:00:00Z",
            },
          ],
          totp: {
            activated_at: "2026-12-01T10:00:00Z",
            recovery_codes_remaining: 8,
          },
        },
      }),
      "POST /v1/auth/logout": () => ({ body: { revoked: true, revoked_sessions: 1 } }),
      "POST /v1/auth/screen-pin/set": () => ({ status: 204 }),
      "POST /v1/auth/screen-pin/remove": () => ({ status: 204 }),
      "DELETE /v1/auth/contacts/c-2": () => ({
        status: 202,
        body: { leaves_at: "2026-12-29T22:00:00Z" },
      }),
      "POST /v1/auth/contacts/c-2/cancel-removal": () => ({ status: 204 }),
      "DELETE /v1/auth/sign-in-methods/external/ext-1": () => ({
        status: 202,
        body: { leaves_at: "2026-12-29T23:00:00Z" },
      }),
      "POST /v1/auth/sign-in-methods/external/ext-1/cancel-removal": () => ({ status: 204 }),
      "DELETE /v1/auth/sign-in-methods/passkeys/pk-1": () => ({ status: 204 }),
      "DELETE /v1/auth/sign-in-methods/totp": () => ({ status: 204 }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new DevicesAndMethodsController({ client });

    assert.equal(await flow.load(), true);
    assert.equal(flow.getSnapshot().sessions.length, 2);
    assert.deepEqual(flow.getSnapshot().screenPin, { is_set: false, digits: 6 });

    await flow.signOutSession("s-phone");
    assert.equal(flow.getSnapshot().sessions.length, 1);

    await flow.setScreenPin("258041");
    assert.equal(flow.getSnapshot().screenPin?.is_set, true);
    await flow.removeScreenPin();
    assert.equal(flow.getSnapshot().screenPin?.is_set, false);

    const removal = await flow.removeContact("c-2");
    assert.deepEqual(removal, { status: "scheduled", leavesAt: "2026-12-29T22:00:00Z" });
    assert.deepEqual(flow.getSnapshot().scheduledRemovals, [
      { kind: "contact", id: "c-2", leavesAt: "2026-12-29T22:00:00Z" },
    ]);

    await flow.cancelContactRemoval("c-2");
    assert.deepEqual(flow.getSnapshot().scheduledRemovals, []);

    await flow.removeExternalAccount("ext-1");
    assert.deepEqual(flow.getSnapshot().scheduledRemovals, [
      { kind: "external_account", id: "ext-1", leavesAt: "2026-12-29T23:00:00Z" },
    ]);
    await flow.cancelExternalAccountRemoval("ext-1");
    assert.deepEqual(flow.getSnapshot().scheduledRemovals, []);

    await flow.removePasskey("pk-1");
    assert.deepEqual(flow.getSnapshot().methods?.passkeys, []);

    await flow.removeTotp();
    assert.equal(flow.getSnapshot().methods?.totp, null);

    await flow.signOutAllSessions();
    assert.deepEqual(flow.getSnapshot().sessions, []);
  });

  test("marks stepUpRequired on 403 step_up_required and sessionLocked on 423", async () => {
    server = await startMockAuthServer({
      "POST /v1/auth/screen-pin/set": () => ({
        status: 403,
        body: { error: "step_up_required", message: "confirm first" },
      }),
      "POST /v1/auth/logout": () => ({
        status: 423,
        body: { error: "session_locked", message: "locked" },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new DevicesAndMethodsController({ client });

    assert.equal(await flow.setScreenPin("2580"), false);
    assert.equal(flow.getSnapshot().stepUpRequired, true);
    assert.equal(flow.getSnapshot().error?.code, "step_up_required");

    assert.equal(await flow.signOutSession("s-1"), false);
    assert.equal(flow.getSnapshot().sessionLocked, true);
  });
});
