import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import {
  AuthClient,
  AuthClientProvider,
  DevicesAndMethodsFlow,
  MembersAndInvitationsFlow,
  RecoveryFlow,
  type RecoveryFlowActions,
  RoleBuilderFlow,
  SignInFlow,
  type SignInFlowActions,
  useAuthClient,
} from "../src/index.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

let server: MockAuthServer | null = null;

function BrokenConsumer() {
  useAuthClient();
  return null;
}

afterEach(async () => {
  await server?.close();
  server = null;
});

describe("React provider, hooks, and headless render-prop slots", () => {
  test("renders all 5 headless flows via AuthClientProvider and executes hook actions over HTTP", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/sign-in/methods": () => ({
        body: {
          ways: ["email_code", "password"],
          addresses: ["email"],
          remember_by_default: false,
          oauth_providers: [],
          telegram_bots: [],
        },
      }),
      "POST /v1/auth/email-otp/start": () => ({
        body: { challenge_id: "rec-hook-1", mfa_credit: false, expires_in_secs: 600 },
      }),
    });

    const client = new AuthClient({ baseUrl: server.baseUrl });
    const capturedSignInActions: SignInFlowActions[] = [];
    const capturedRecoveryActions: RecoveryFlowActions[] = [];

    const html = renderToStaticMarkup(
      <AuthClientProvider client={client}>
        <SignInFlow tenantId="tenant-1" autoLoadMethods={false}>
          {({ state, actions }) => {
            capturedSignInActions.push(actions);
            return <div data-flow="sign-in" data-phase={state.phase} />;
          }}
        </SignInFlow>
        <RecoveryFlow tenantId="tenant-1">
          {({ state, actions }) => {
            capturedRecoveryActions.push(actions);
            return <div data-flow="recovery" data-phase={state.phase} />;
          }}
        </RecoveryFlow>
        <DevicesAndMethodsFlow autoLoad={false}>
          {({ state }) => <div data-flow="devices" data-sessions={String(state.sessions.length)} />}
        </DevicesAndMethodsFlow>
        <MembersAndInvitationsFlow autoLoad={false} initialPlaceId="place-1">
          {({ state }) => <div data-flow="members" data-place={state.placeIdFilter ?? ""} />}
        </MembersAndInvitationsFlow>
        <RoleBuilderFlow autoLoad={false} initialPlaceId="place-1">
          {({ state }) => <div data-flow="roles" data-groups={String(state.groups.length)} />}
        </RoleBuilderFlow>
      </AuthClientProvider>,
    );

    assert.ok(html.includes('data-flow="sign-in" data-phase="loading_methods"'));
    assert.ok(html.includes('data-flow="recovery" data-phase="request"'));
    assert.ok(html.includes('data-flow="devices" data-sessions="0"'));
    assert.ok(html.includes('data-flow="members" data-place="place-1"'));
    assert.ok(html.includes('data-flow="roles"'));

    const loaded = await capturedSignInActions[0]?.loadMethods();
    assert.deepEqual(loaded?.ways, ["email_code", "password"]);

    const started = await capturedRecoveryActions[0]?.requestCode("alice@example.org");
    assert.equal(started?.challenge_id, "rec-hook-1");
  });

  test("useAuthClient throws structured invalid_config error outside provider when no client given", () => {
    assert.throws(() => renderToStaticMarkup(<BrokenConsumer />), /invalid_config/);
  });
});
