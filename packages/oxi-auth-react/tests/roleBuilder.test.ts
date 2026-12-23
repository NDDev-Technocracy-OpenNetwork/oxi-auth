import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import {
  AuthClient,
  computeRolePatchDiff,
  MODULE_PERMISSION_CATALOG,
  type PermissionCatalogItem,
  RoleBuilderController,
} from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

const PROJECT_CATALOG: readonly PermissionCatalogItem[] = [
  ...MODULE_PERMISSION_CATALOG,
  { code: "books.read", group: "books", scope: "place", implies: [] },
  { code: "books.write", group: "books", scope: "place", implies: ["books.read"] },
  { code: "books.publish", group: "books", scope: "place", implies: ["books.write"] },
  { code: "books.audit", group: "books", scope: "place", implies: [] },
  { code: "books.admin", group: "books", scope: "place", implies: ["books.audit"] },
];

describe("RoleBuilderController", () => {
  test("enforces caller grant bounds, transitive implications, /v1/auth/can checks, and role CRUD", async () => {
    const createdPayloads: Record<string, unknown>[] = [];
    const patchedPayloads: Record<string, unknown>[] = [];

    server = await startMockAuthServer({
      "GET /v1/auth/rights": () => ({
        body: {
          place_id: "place-1",
          is_owner: false,
          place_closed: false,
          permissions: [
            "auth.roles.edit",
            "auth.roles.assign",
            "auth.members.view",
            "books.read",
            "books.write",
            "books.admin",
          ],
        },
      }),
      "GET /v1/auth/roles": () => ({
        body: {
          roles: [
            { id: "role-owner", name: "Owner", is_owner: true, permissions: [] },
            {
              id: "role-editor",
              name: "Editor",
              is_owner: false,
              permissions: ["books.read"],
            },
          ],
        },
      }),
      "POST /v1/auth/can": (req) => {
        const body = req.body as { questions: Array<{ permission: string; place_id: string }> };
        assert.ok(body.questions.length <= 50);
        return {
          body: {
            active: true,
            answers: body.questions.map((q) => ({
              allowed: q.permission !== "books.write",
              ...(q.permission === "books.write" ? { reason: "permission_missing" } : {}),
            })),
          },
        };
      },
      "POST /v1/auth/roles/create": (req) => {
        createdPayloads.push(req.body as Record<string, unknown>);
        return { status: 201, body: { id: "role-new" } };
      },
      "PATCH /v1/auth/roles/role-editor": (req) => {
        patchedPayloads.push(req.body as Record<string, unknown>);
        return { status: 204 };
      },
      "DELETE /v1/auth/roles/role-editor": () => ({ status: 204 }),
      "POST /v1/auth/roles/assignments": () => ({ status: 201, body: { id: "asgn-1" } }),
      "DELETE /v1/auth/roles/assignments/asgn-1": () => ({ status: 204 }),
      "POST /v1/auth/roles/personal": () => ({ status: 201, body: { id: "pers-1" } }),
      "DELETE /v1/auth/roles/personal/pers-1": () => ({ status: 204 }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RoleBuilderController({
      client,
      catalog: PROJECT_CATALOG,
      initialPlaceId: "place-1",
    });

    assert.equal(await flow.load(), true);
    assert.equal(flow.getSnapshot().canEditRoles, true);
    assert.equal(flow.getSnapshot().canAssignRoles, true);

    flow.startCreateRole("Branch Manager");

    const findBox = (code: string) => {
      for (const group of flow.getSnapshot().groups) {
        const found = group.items.find((item) => item.code === code);
        if (found !== undefined) {
          return found;
        }
      }
      return undefined;
    };

    assert.equal(findBox("books.publish")?.disabled, true);
    assert.equal(findBox("books.publish")?.disabledReason, "caller_lacks_permission");
    flow.togglePermission("books.publish");
    assert.deepEqual(flow.getSnapshot().effectivePermissions, []);

    assert.equal(findBox("books.admin")?.disabled, true);
    assert.equal(findBox("books.admin")?.disabledReason, "caller_lacks_implied_permission");

    flow.togglePermission("auth.roles.assign");
    assert.equal(findBox("auth.roles.assign")?.checked, true);
    assert.equal(findBox("auth.members.view")?.checked, true);
    assert.equal(findBox("auth.members.view")?.explicitlyChecked, false);
    assert.deepEqual(findBox("auth.members.view")?.impliedBy, ["auth.roles.assign"]);
    assert.deepEqual(flow.getSnapshot().effectivePermissions, [
      "auth.members.view",
      "auth.roles.assign",
    ]);

    flow.uncheckWithDependents("auth.members.view");
    assert.deepEqual(flow.getSnapshot().effectivePermissions, []);

    flow.togglePermission("books.write");
    assert.deepEqual(flow.getSnapshot().effectivePermissions, ["books.read", "books.write"]);
    const createdId = await flow.saveDraft();
    assert.equal(createdId, "role-new");
    assert.deepEqual(createdPayloads, [
      {
        name: "Branch Manager",
        permissions: ["books.read", "books.write"],
      },
    ]);

    await flow.verifyPermissionsWithCan(["books.read", "books.write"], "place-1");
    flow.startEditRole("role-editor");
    assert.equal(findBox("books.write")?.disabled, true);
    assert.equal(findBox("books.write")?.disabledReason, "can_check_denied");

    flow.setDraftName("Senior Editor");
    flow.togglePermission("auth.members.view");
    await flow.saveDraft();
    assert.deepEqual(patchedPayloads, [
      {
        name: "Senior Editor",
        add: ["auth.members.view"],
      },
    ]);

    flow.startEditRole("role-owner");
    assert.equal(findBox("books.read")?.disabledReason, "owner_role_locked");

    assert.equal(await flow.retireRole("role-editor"), true);
    assert.equal(
      await flow.assignRole({
        membership_id: "m-1",
        role_id: "role-new",
        place_id: "place-1",
      }),
      "asgn-1",
    );
    assert.equal(await flow.revokeAssignment("asgn-1"), true);
    assert.equal(
      await flow.setPersonalPermission({
        membership_id: "m-1",
        permission: "books.read",
        effect: "add",
        place_id: "place-1",
      }),
      "pers-1",
    );
    assert.equal(await flow.liftPersonalPermission("pers-1"), true);
  });

  test("chunks /v1/auth/can requests into batches of at most 50 questions", async () => {
    const batchSizes: number[] = [];
    server = await startMockAuthServer({
      "POST /v1/auth/can": (req) => {
        const body = req.body as { questions: Array<{ permission: string }> };
        batchSizes.push(body.questions.length);
        return {
          body: {
            active: true,
            answers: body.questions.map(() => ({ allowed: true })),
          },
        };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RoleBuilderController({ client, initialPlaceId: "place-1" });
    const codes = Array.from({ length: 120 }, (_, i) => `perm.${String(i)}`);
    const checks = await flow.verifyPermissionsWithCan(codes, "place-1");
    assert.deepEqual(batchSizes, [50, 50, 20]);
    assert.equal(checks?.["perm.119"]?.allowed, true);
  });

  test("computes minimal PATCH diff for role edits", () => {
    assert.deepEqual(
      computeRolePatchDiff("Reader", ["books.read", "auth.members.view"], "Reader", [
        "books.read",
        "books.write",
      ]),
      {
        add: ["books.write"],
        remove: ["auth.members.view"],
      },
    );
  });

  test("includes all 14 Rust 0.2.0 module permissions", () => {
    const codes = MODULE_PERMISSION_CATALOG.map((item) => item.code);
    assert.equal(codes.length, 14);
    assert.ok(codes.includes("auth.members.recover"));
    assert.ok(codes.includes("auth.trusted_places.manage"));
  });

  test("allows an owner with verifyCallerWithCan to grant service-only auth.rights.ask even when /v1/auth/can denies it for the human caller", async () => {
    const askedPermissions: string[][] = [];
    const createdPayloads: Record<string, unknown>[] = [];

    server = await startMockAuthServer({
      "GET /v1/auth/rights": () => ({
        body: {
          place_id: "place-1",
          is_owner: true,
          place_closed: false,
          permissions: [],
        },
      }),
      "GET /v1/auth/roles": () => ({
        body: {
          roles: [{ id: "role-owner", name: "Owner", is_owner: true, permissions: [] }],
        },
      }),
      "POST /v1/auth/can": (req) => {
        const body = req.body as { questions: Array<{ permission: string; place_id: string }> };
        askedPermissions.push(body.questions.map((q) => q.permission));
        return {
          body: {
            active: true,
            answers: body.questions.map((q) => {
              if (q.permission === "auth.rights.ask") {
                return { allowed: false, reason: "permission_missing" };
              }
              if (q.permission === "auth.roles.edit") {
                return { allowed: false, reason: "step_up_required" };
              }
              return { allowed: true };
            }),
          },
        };
      },
      "POST /v1/auth/roles/create": (req) => {
        createdPayloads.push(req.body as Record<string, unknown>);
        return { status: 201, body: { id: "role-svc" } };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RoleBuilderController({
      client,
      catalog: MODULE_PERMISSION_CATALOG,
      initialPlaceId: "place-1",
      verifyCallerWithCan: true,
    });

    assert.equal(await flow.load(), true);
    assert.equal(askedPermissions.length, 1);
    assert.equal(askedPermissions[0]?.includes("auth.rights.ask"), false);

    // Even when /v1/auth/can is explicitly queried for service-only auth.rights.ask and
    // returns a denial for the human owner, the owner can still grant it to a service role.
    await flow.verifyPermissionsWithCan(["auth.rights.ask", "auth.roles.edit"], "place-1");
    assert.equal(flow.getSnapshot().canChecks["auth.rights.ask"]?.allowed, false);
    assert.equal(flow.getSnapshot().canEditRoles, true);

    flow.startCreateRole("Token Checker Service");
    const rightsAskBox = flow
      .getSnapshot()
      .groups.flatMap((g) => g.items)
      .find((item) => item.code === "auth.rights.ask");
    assert.equal(rightsAskBox?.disabled, false);
    assert.equal(rightsAskBox?.disabledReason, null);

    flow.togglePermission("auth.rights.ask");
    assert.deepEqual(flow.getSnapshot().effectivePermissions, ["auth.rights.ask"]);

    const createdId = await flow.saveDraft();
    assert.equal(createdId, "role-svc");
    assert.deepEqual(createdPayloads, [
      {
        name: "Token Checker Service",
        permissions: ["auth.rights.ask"],
      },
    ]);
  });

  test("does not permanently disable permissions on step_up_required, not_for_performer, or non-person performers", async () => {
    const customCatalog: readonly PermissionCatalogItem[] = [
      ...MODULE_PERMISSION_CATALOG,
      {
        code: "svc.sync",
        group: "svc",
        scope: "organization",
        implies: [],
        performers: ["service"],
      },
    ];

    server = await startMockAuthServer({
      "GET /v1/auth/rights": () => ({
        body: {
          place_id: "place-1",
          is_owner: false,
          place_closed: false,
          permissions: [
            "auth.roles.edit",
            "auth.roles.assign",
            "auth.members.view",
            "auth.members.manage",
            "auth.places.manage",
            "svc.sync",
          ],
        },
      }),
      "GET /v1/auth/roles": () => ({
        body: { roles: [] },
      }),
      "POST /v1/auth/can": (req) => {
        const body = req.body as { questions: Array<{ permission: string; place_id: string }> };
        return {
          body: {
            active: true,
            answers: body.questions.map((q) => {
              if (
                q.permission === "auth.roles.edit" ||
                q.permission === "auth.roles.assign" ||
                q.permission === "auth.members.manage"
              ) {
                return { allowed: false, reason: "step_up_required" };
              }
              if (q.permission === "auth.places.manage") {
                return { allowed: false, reason: "not_for_performer" };
              }
              if (q.permission === "svc.sync" || q.permission === "auth.members.view") {
                return { allowed: false, reason: "permission_missing" };
              }
              return { allowed: true };
            }),
          },
        };
      },
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const flow = new RoleBuilderController({
      client,
      catalog: customCatalog,
      initialPlaceId: "place-1",
      verifyCallerWithCan: true,
    });

    assert.equal(await flow.load(), true);
    await flow.verifyPermissionsWithCan(["svc.sync"], "place-1");

    const snap = flow.getSnapshot();
    assert.equal(snap.canEditRoles, true);
    assert.equal(snap.canAssignRoles, true);

    const findBox = (code: string) =>
      flow
        .getSnapshot()
        .groups.flatMap((g) => g.items)
        .find((item) => item.code === code);

    flow.startCreateRole("Delegate");
    assert.equal(findBox("auth.members.manage")?.disabled, false);
    assert.equal(findBox("auth.members.manage")?.disabledReason, null);
    assert.equal(findBox("auth.places.manage")?.disabled, false);
    assert.equal(findBox("svc.sync")?.disabled, false);

    // Real permission_missing denial on a person-performable permission still blocks granting
    // both the permission itself and anything that transitively implies it.
    assert.equal(findBox("auth.members.view")?.disabled, true);
    assert.equal(findBox("auth.members.view")?.disabledReason, "can_check_denied");
    assert.equal(findBox("auth.roles.assign")?.disabled, true);
    assert.equal(findBox("auth.roles.assign")?.disabledReason, "caller_lacks_implied_permission");
  });
});
