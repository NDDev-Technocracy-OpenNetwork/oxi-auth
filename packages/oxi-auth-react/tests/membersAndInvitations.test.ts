import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { AuthClient, MembersAndInvitationsController } from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

describe("MembersAndInvitationsController", () => {
  test("filters by place, manages invitations with requires_second_factor, onboards, and moderates members", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/members": (req) => {
        if (req.query.after === "m-1") {
          return {
            body: {
              members: [
                {
                  membership_id: "m-2",
                  person_id: "p-2",
                  tenant_id: "t-1",
                  status: "active",
                  person_status: "active",
                  display_name: "Bob",
                  requires_second_factor: false,
                  assignments: [],
                },
              ],
            },
          };
        }
        return {
          body: {
            members: [
              {
                membership_id: "m-1",
                person_id: "p-1",
                tenant_id: "t-1",
                status: "active",
                person_status: "active",
                display_name: "Alice",
                requires_second_factor: true,
                recovery_pending_since: "2026-12-22T12:00:00Z",
                assignments: [],
              },
            ],
            next_after: "m-1",
          },
        };
      },
      "GET /v1/auth/invitations": () => ({
        body: {
          invitations: [
            {
              id: "inv-1",
              place_id: "place-branch",
              email: "new@example.org",
              role_id: "role-staff",
              invited_by: "p-owner",
              created_at: "2026-12-21T10:00:00Z",
              expires_at: "2026-12-28T10:00:00Z",
            },
          ],
        },
      }),
      "GET /v1/auth/members/m-1": () => ({
        body: {
          membership_id: "m-1",
          person_id: "p-1",
          tenant_id: "t-1",
          status: "active",
          person_status: "active",
          display_name: "Alice",
          requires_second_factor: true,
          recovery_pending_since: "2026-12-22T12:00:00Z",
          assignments: [],
          contacts: [
            {
              id: "c-1",
              kind: "email",
              value: "alice@example.org",
              in_full: true,
              proved: true,
              primary: true,
            },
          ],
        },
      }),
      "POST /v1/auth/invitations": (req) => {
        const body = req.body as Record<string, unknown>;
        assert.equal(body.requires_second_factor, true);
        return {
          status: 201,
          body: {
            id: "inv-2",
            place_id: "place-branch",
            email: "coordinator@example.org",
            role_id: "role-staff",
            invited_by: "p-owner",
            created_at: "2026-12-22T22:00:00Z",
            expires_at: "2026-12-29T22:00:00Z",
          },
        };
      },
      "POST /v1/auth/invitations/inv-2/renew": () => ({
        body: {
          id: "inv-2",
          place_id: "place-branch",
          email: "coordinator@example.org",
          role_id: "role-staff",
          invited_by: "p-owner",
          created_at: "2026-12-22T22:00:00Z",
          expires_at: "2027-01-05T22:00:00Z",
        },
      }),
      "DELETE /v1/auth/invitations/inv-2": () => ({ status: 204 }),
      "POST /v1/auth/members/onboard": () => ({
        status: 201,
        body: {
          invitation_id: "inv-desk",
          place_id: "place-branch",
          email: "reader@example.org",
          display_name: "Reader",
          requires_second_factor: false,
          expires_at: "2026-12-29T22:00:00Z",
        },
      }),
      "POST /v1/auth/members/m-1/suspend": () => ({ status: 204 }),
      "POST /v1/auth/members/m-1/resume": () => ({ status: 204 }),
      "POST /v1/auth/members/m-1/end": () => ({ status: 204 }),
      "POST /v1/auth/members/m-1/recover-contact": () => ({
        body: { challenge_id: "help-ch-1", expires_in_secs: 600 },
      }),
      "POST /v1/auth/members/m-1/confirm-recovery": () => ({ status: 204 }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new MembersAndInvitationsController({
      client,
      initialPlaceId: "place-branch",
    });

    assert.equal(await flow.load(), true);
    assert.equal(server.requests[0]?.query.place_id, "place-branch");
    assert.equal(server.requests[1]?.query.place_id, "place-branch");
    assert.equal(flow.getSnapshot().members.length, 1);
    assert.equal(flow.getSnapshot().invitations.length, 1);

    await flow.loadMore();
    assert.equal(flow.getSnapshot().members.length, 2);
    assert.equal(flow.getSnapshot().nextAfter, null);

    await flow.openMemberCard("m-1");
    assert.equal(flow.getSnapshot().selectedMember?.contacts?.length, 1);

    await flow.createInvitation({
      place_id: "place-branch",
      email: "coordinator@example.org",
      role_id: "role-staff",
      requires_second_factor: true,
    });
    assert.equal(flow.getSnapshot().invitations.length, 2);

    await flow.renewInvitation("inv-2", { expires_in_secs: 1_209_600 });
    assert.equal(flow.getSnapshot().invitations[0]?.expires_at, "2027-01-05T22:00:00Z");

    await flow.revokeInvitation("inv-2");
    assert.equal(flow.getSnapshot().invitations.length, 1);

    await flow.onboardMember({
      place_id: "place-branch",
      email: "reader@example.org",
      display_name: "Reader",
    });
    assert.equal(flow.getSnapshot().lastOnboarded?.invitation_id, "inv-desk");

    await flow.suspendMember("m-1");
    assert.equal(flow.getSnapshot().selectedMember?.status, "suspended");
    await flow.resumeMember("m-1");
    assert.equal(flow.getSnapshot().selectedMember?.status, "active");

    await flow.recoverMemberContact("m-1", {
      lost_contact_id: "c-1",
      new_email: "alice-new@example.org",
    });
    assert.equal(flow.getSnapshot().lastRecoveryChallenge?.challenge.challenge_id, "help-ch-1");

    await flow.confirmMemberRecovery("m-1");
    assert.equal(flow.getSnapshot().selectedMember?.recovery_pending_since, undefined);

    await flow.endMember("m-1");
    assert.equal(flow.getSnapshot().selectedMember?.status, "ended");
  });
});
