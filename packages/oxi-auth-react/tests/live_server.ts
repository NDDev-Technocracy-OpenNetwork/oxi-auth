import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  AuthApiError,
  AuthClient,
  type FetchLike,
  RecoveryController,
  SignInController,
} from "../src/index.ts";

interface LiveConfig {
  readonly baseUrl: string;
  readonly origin: string;
  readonly host: string;
  readonly mailCaptureUrl: string;
  readonly openTenantId: string;
  readonly openEmail: string;
  readonly strictTenantId: string;
  readonly strictEmail: string;
  readonly password: string;
}

interface CapturedEmail {
  readonly to?: readonly string[];
  readonly subject?: string;
  readonly text?: string;
  readonly html?: string;
}

interface CookieRecord {
  readonly value: string;
  readonly raw: string;
}

class BrowserCookieJar {
  private readonly cookies = new Map<string, CookieRecord>();

  applySetCookies(headers: Headers): void {
    const rawList = headers.getSetCookie();
    for (const raw of rawList) {
      const firstPart = raw.split(";")[0];
      if (firstPart === undefined) {
        continue;
      }
      const eq = firstPart.indexOf("=");
      if (eq <= 0) {
        continue;
      }
      const name = firstPart.slice(0, eq).trim();
      const value = firstPart.slice(eq + 1).trim();
      const lower = raw.toLowerCase();
      if (lower.includes("max-age=0") || value.length === 0) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, { value, raw });
      }
    }
  }

  headerValue(): string | null {
    if (this.cookies.size === 0) {
      return null;
    }
    const pairs: string[] = [];
    for (const [name, entry] of this.cookies) {
      pairs.push(`${name}=${entry.value}`);
    }
    return pairs.join("; ");
  }

  get(name: string): CookieRecord | undefined {
    return this.cookies.get(name);
  }
}

function createBrowserFetch(origin: string, host: string, jar: BrowserCookieJar): FetchLike {
  return async (input, init) => {
    const headers = new Headers(init?.headers);
    if (!headers.has("origin")) {
      headers.set("origin", origin);
    }
    if (!headers.has("host")) {
      headers.set("host", host);
    }
    if (!headers.has("sec-fetch-site")) {
      headers.set("sec-fetch-site", "same-origin");
    }
    const credentials = init?.credentials ?? "include";
    if (credentials === "include" && !headers.has("cookie")) {
      const cookie = jar.headerValue();
      if (cookie !== null) {
        headers.set("cookie", cookie);
      }
    }
    const response = await globalThis.fetch(input, { ...init, headers });
    jar.applySetCookies(response.headers);
    return response;
  };
}

function decodeBase32(input: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = input.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) {
      throw new Error(`Invalid base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

function generateTotpCode(secretBase32: string, stepOffset = 0): string {
  const key = decodeBase32(secretBase32);
  const step = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const b0 = digest[offset] ?? 0;
  const b1 = digest[offset + 1] ?? 0;
  const b2 = digest[offset + 2] ?? 0;
  const b3 = digest[offset + 3] ?? 0;
  const binary = ((b0 & 0x7f) << 24) | ((b1 & 0xff) << 16) | ((b2 & 0xff) << 8) | (b3 & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

async function waitForEmailCode(
  mailCaptureUrl: string,
  recipient: string,
  minCount: number,
): Promise<{ readonly code: string; readonly count: number }> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const res = await globalThis.fetch(mailCaptureUrl);
    assert.equal(res.status, 200, "mail capture endpoint must respond 200");
    const all = (await res.json()) as readonly CapturedEmail[];
    const matching = all.filter((entry) => entry.to?.includes(recipient) === true);
    if (matching.length >= minCount) {
      const latest = matching[matching.length - 1];
      const text = latest?.text ?? "";
      const match = /\b(\d{6,8})\b/.exec(text);
      if (match?.[1] !== undefined) {
        return { code: match[1], count: matching.length };
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`Timed out waiting for OTP email to ${recipient}`);
}

async function expectAuthApiError(
  action: () => Promise<unknown>,
  expectedStatus: number,
  expectedCode: string,
  forbiddenSubstrings: readonly string[] = [],
): Promise<AuthApiError> {
  try {
    await action();
  } catch (err: unknown) {
    assert.ok(err instanceof AuthApiError, `expected AuthApiError, got ${String(err)}`);
    assert.equal(err.status, expectedStatus, `unexpected status for ${err.code}`);
    assert.equal(err.code, expectedCode, `unexpected error code`);
    const serialized = `${err.message} ${JSON.stringify(err.toFlowError())}`;
    for (const secret of forbiddenSubstrings) {
      assert.equal(serialized.includes(secret), false, `error leaked forbidden value: ${secret}`);
    }
    return err;
  }
  throw new Error(`Expected AuthApiError(${expectedStatus}, ${expectedCode}), but call succeeded`);
}

async function main(): Promise<void> {
  const configPath = process.argv[2];
  assert.ok(configPath !== undefined, "config JSON path argument is required");
  const config = JSON.parse(readFileSync(configPath, "utf8")) as LiveConfig;

  const openJar = new BrowserCookieJar();
  const openSession: { accessToken: string | null; deviceMark: string } = {
    accessToken: null,
    deviceMark: "",
  };
  const openClient = new AuthClient({
    baseUrl: config.baseUrl,
    credentials: "include",
    getAccessToken: () => openSession.accessToken,
    getTenantId: () => config.openTenantId,
    getDeviceMark: () => openSession.deviceMark,
    onDeviceMark: (mark) => {
      openSession.deviceMark = mark;
    },
    fetch: createBrowserFetch(config.origin, config.host, openJar),
  });

  // 1. Wrong password returns real 401 AuthApiError with zero secret/email leakage.
  const wrongPassword = "not the right phrase at all";
  const openSignIn = new SignInController({
    client: openClient,
    tenantId: config.openTenantId,
    onAuthenticated: (session) => {
      openSession.accessToken = session.access_token;
    },
  });
  const failedOutcome = await openSignIn.submitPassword(config.openEmail, wrongPassword);
  assert.equal(failedOutcome, null);
  assert.equal(openSignIn.getSnapshot().phase, "identify");
  assert.equal(openSignIn.getSnapshot().error?.status, 401);
  assert.equal(openSignIn.getSnapshot().error?.code, "invalid_credentials");

  await expectAuthApiError(
    () =>
      openClient.loginWithPassword({
        tenant_id: config.openTenantId,
        identifier: config.openEmail,
        password: wrongPassword,
      }),
    401,
    "invalid_credentials",
    [wrongPassword, config.openEmail],
  );

  // 2. Cross-site request is rejected with real 403 cross_site_request.
  await expectAuthApiError(
    () =>
      openClient.loginWithPassword(
        {
          tenant_id: config.openTenantId,
          identifier: config.openEmail,
          password: config.password,
        },
        {
          headers: {
            origin: "https://evil.example",
            "sec-fetch-site": "cross-site",
          },
        },
      ),
    403,
    "cross_site_request",
    [config.password, config.openEmail],
  );

  // 3. Password login via SignInController sets HttpOnly cookie and x-oxi-device mark.
  const loginOutcome = await openSignIn.submitPassword(config.openEmail, config.password, {
    issueIdToken: true,
  });
  assert.ok(loginOutcome !== null && loginOutcome.kind === "authenticated");
  assert.equal(openSignIn.getSnapshot().phase, "authenticated");
  const initialSession = loginOutcome.session;
  assert.equal(initialSession.tenant_id, config.openTenantId);
  assert.equal(initialSession.refresh_token, undefined);
  assert.ok(initialSession.id_token_jwt !== undefined && initialSession.id_token_jwt.length > 0);
  assert.ok(openSession.accessToken !== null && openSession.accessToken.length > 0);
  assert.ok(openSession.deviceMark.length > 0, "server must issue x-oxi-device mark");

  const refreshCookieBefore = openJar.get("__Host-oxi_refresh");
  assert.ok(refreshCookieBefore !== undefined, "server must set __Host-oxi_refresh cookie");
  assert.ok(refreshCookieBefore.raw.toLowerCase().includes("httponly"));
  assert.ok(refreshCookieBefore.raw.toLowerCase().includes("secure"));
  assert.ok(refreshCookieBefore.raw.toLowerCase().includes("samesite=strict"));

  // 4. GET /v1/auth/me returns real interactive caller profile.
  const me = await openClient.getMe();
  assert.equal(me.principal_kind, "interactive");
  assert.equal(me.tenant_id, config.openTenantId);
  assert.equal(me.session_id, initialSession.session_id);
  assert.ok(me.amr.includes("pwd"));
  assert.ok(me.person !== undefined);
  assert.equal(me.person.person_id, initialSession.person_id);
  assert.equal(me.person.screen_locked, false);

  // 5. Refresh session using real HttpOnly cookie + Origin/Host headers, and reject mixed creds.
  const refreshed = await openClient.refresh({ issue_id_token: true });
  assert.equal(refreshed.session_id, initialSession.session_id);
  assert.equal(refreshed.refresh_token, undefined);
  assert.notEqual(refreshed.access_token, initialSession.access_token);
  const refreshCookieAfter = openJar.get("__Host-oxi_refresh");
  assert.ok(refreshCookieAfter !== undefined);
  assert.notEqual(refreshCookieAfter.value, refreshCookieBefore.value);

  openSession.accessToken = refreshed.access_token;
  const meAfterRefresh = await openClient.getMe();
  assert.equal(meAfterRefresh.session_id, initialSession.session_id);

  await expectAuthApiError(
    () => openClient.refresh({ refresh_token: "mixed-body-refresh-token" }),
    400,
    "mixed_credentials_rejected",
    ["mixed-body-refresh-token"],
  );

  // 6. Contacts CRUD and last-auth-method guard against real PostgreSQL.
  const initialContacts = await openClient.listContacts();
  assert.equal(initialContacts.length, 1);
  const primaryContact = initialContacts[0];
  assert.ok(primaryContact !== undefined);
  assert.equal(primaryContact.kind, "email");
  assert.equal(primaryContact.value, config.openEmail);
  assert.equal(primaryContact.in_full, true);
  assert.equal(primaryContact.proved, true);
  assert.equal(primaryContact.primary, true);

  const secondaryEmail = "second-live@open.example.test";
  const addedContact = await openClient.addEmailContact({ email: secondaryEmail });
  assert.equal(addedContact.kind, "email");
  assert.equal(addedContact.value, secondaryEmail);
  assert.equal(addedContact.proved, false);
  assert.equal(addedContact.primary, false);

  const twoContacts = await openClient.listContacts();
  assert.equal(twoContacts.length, 2);

  await expectAuthApiError(
    () => openClient.removeContact(primaryContact.id),
    409,
    "last_auth_method_guard",
    [config.openEmail],
  );

  const removedSecondary = await openClient.removeContact(addedContact.id);
  assert.deepEqual(removedSecondary, { status: "removed" });

  // 6b. Public sign-in methods discovery (0.2.0 GET /v1/auth/sign-in/methods).
  const signInMethods = await openClient.getSignInMethods();
  assert.ok(signInMethods.ways.includes("password"));
  assert.ok(signInMethods.addresses.includes("email"));
  assert.equal(typeof signInMethods.remember_by_default, "boolean");
  assert.ok(
    signInMethods.remember_days === undefined || typeof signInMethods.remember_days === "number",
  );
  assert.ok(Array.isArray(signInMethods.oauth_providers));
  assert.ok(Array.isArray(signInMethods.telegram_bots));

  // 6c. Screen PIN lifecycle (0.2.0 /v1/auth/screen-pin/{set,lock,unlock,remove}) + double-click 409.
  const pinInitial = await openClient.getScreenPin();
  assert.equal(pinInitial.is_set, false);
  assert.equal(pinInitial.digits, 6);

  const livePin = "294718";
  const wrongPin = "839204";
  await openClient.setScreenPin({ pin: livePin });
  const pinSet = await openClient.getScreenPin();
  assert.equal(pinSet.is_set, true);

  await openClient.lockScreen();
  const meLocked = await openClient.getMe();
  assert.equal(meLocked.person?.screen_locked, true);
  await expectAuthApiError(() => openClient.listContacts(), 423, "session_locked");

  const wrongPinErr = await expectAuthApiError(
    () => openClient.unlockScreen({ pin: wrongPin }),
    401,
    "wrong_screen_pin",
    [wrongPin, livePin],
  );
  assert.equal(wrongPinErr.isWrongScreenPin(), true);
  assert.ok(wrongPinErr.attemptsLeft !== undefined && wrongPinErr.attemptsLeft >= 1);

  await openClient.unlockScreen({ pin: livePin });
  const doubleUnlockErr = await expectAuthApiError(
    () => openClient.unlockScreen({ pin: livePin }),
    409,
    "session_not_locked",
    [livePin],
  );
  assert.equal(doubleUnlockErr.isSessionNotLocked(), true);

  const meUnlocked = await openClient.getMe();
  assert.equal(meUnlocked.person?.screen_locked, false);

  await openClient.removeScreenPin();
  const pinRemoved = await openClient.getScreenPin();
  assert.equal(pinRemoved.is_set, false);

  // 6d. Rights & Roles room (0.2.0 /v1/auth/rights, /v1/auth/roles, /v1/auth/can).
  const myRights = await openClient.getMyRights();
  assert.equal(myRights.place_id, config.openTenantId);
  assert.equal(myRights.is_owner, true);
  assert.equal(myRights.place_closed, false);

  const createdRole = await openClient.createRole({
    name: "Live React Auditor",
    permissions: ["auth.journal.view"],
  });
  assert.ok(createdRole.id.length > 0);
  await openClient.editRole(createdRole.id, { add: ["auth.members.view"] });

  const rolesList = await openClient.listRoles();
  const auditorRole = rolesList.roles.find((r) => r.id === createdRole.id);
  assert.ok(auditorRole !== undefined);
  assert.ok(auditorRole.permissions.includes("auth.journal.view"));
  assert.ok(auditorRole.permissions.includes("auth.members.view"));

  const canRes = await openClient.checkCan({
    questions: [{ permission: "auth.journal.view", place_id: config.openTenantId }],
  });
  assert.equal(canRes.active, true);
  assert.equal(canRes.answers[0]?.allowed, true);

  await openClient.retireRole(createdRole.id);

  // 6e. Trusted Places room (0.2.0 /v1/auth/trusted-places).
  const trustedPlaces = await openClient.getTrustedPlaces();
  assert.equal(trustedPlaces.rule, "either");
  const computer = await openClient.registerTrustedComputer({ label: "Live React Host" });
  assert.ok(computer.id.length > 0 && computer.token.length > 0);
  await openClient.revokeTrustedComputer(computer.id);

  // 7. Mandatory MFA enrollment -> TOTP enroll/confirm -> re-login 202 mfa_required -> complete.
  const strictJar = new BrowserCookieJar();
  const strictSession: { accessToken: string | null } = { accessToken: null };
  const strictClient = new AuthClient({
    baseUrl: config.baseUrl,
    credentials: "include",
    getAccessToken: () => strictSession.accessToken,
    getTenantId: () => config.strictTenantId,
    fetch: createBrowserFetch(config.origin, config.host, strictJar),
  });
  const strictSignIn = new SignInController({
    client: strictClient,
    tenantId: config.strictTenantId,
    onAuthenticated: (session) => {
      strictSession.accessToken = session.access_token;
    },
  });

  const enrollOutcome = await strictSignIn.submitPassword(config.strictEmail, config.password);
  assert.ok(enrollOutcome !== null && enrollOutcome.kind === "mfa_enrollment_required");
  assert.equal(strictSignIn.getSnapshot().phase, "mfa_enrollment_required");

  const totpEnrolled = await strictSignIn.beginTotpEnrollment();
  assert.ok(totpEnrolled !== null);
  assert.ok(totpEnrolled.secret_base32.length >= 16);
  assert.ok(totpEnrolled.recovery_codes.length >= 8);
  const recoveryCode = totpEnrolled.recovery_codes[0];
  assert.ok(recoveryCode !== undefined);

  const totpCode = generateTotpCode(totpEnrolled.secret_base32);
  const upgradedSession = await strictSignIn.confirmTotpEnrollment(totpCode);
  assert.ok(upgradedSession !== null);
  assert.equal(strictSignIn.getSnapshot().phase, "authenticated");
  assert.ok(strictSession.accessToken !== null && strictSession.accessToken.length > 0);

  const strictMe = await strictClient.getMe();
  assert.ok(strictMe.amr.includes("totp"));

  const strictLoggedOut = await strictClient.logout();
  assert.equal(strictLoggedOut.revoked, true);
  assert.equal(strictLoggedOut.revoked_sessions, 1);

  const strictSecondLogin = new SignInController({
    client: strictClient,
    tenantId: config.strictTenantId,
    onAuthenticated: (session) => {
      strictSession.accessToken = session.access_token;
    },
  });
  const challengeOutcome = await strictSecondLogin.submitPassword(
    config.strictEmail,
    config.password,
  );
  assert.ok(challengeOutcome !== null && challengeOutcome.kind === "mfa_challenge");
  assert.equal(strictSecondLogin.getSnapshot().phase, "second_step");
  assert.ok(challengeOutcome.challenge.methods.includes("totp"));

  // Replaying the exact TOTP code used at confirmation must be refused without leaking the code.
  const replayAttempt = await strictSecondLogin.submitSecondStep({ code: totpCode });
  assert.equal(replayAttempt, null);
  assert.equal(strictSecondLogin.getSnapshot().phase, "second_step");
  const replayErr = strictSecondLogin.getSnapshot().error;
  assert.ok(replayErr !== null);
  assert.equal(replayErr.status, 401);
  assert.ok(
    replayErr.code === "totp_replay_detected" || replayErr.code === "invalid_totp_code",
    `unexpected TOTP replay code: ${replayErr.code}`,
  );

  // Completing second step with a real recovery code succeeds cleanly.
  // On servers with single-use MFA challenges, the failed replay consumed the first
  // challenge; SignInController must recover cleanly back to "identify" on invalid_mfa_challenge
  // so re-submitting password obtains a fresh challenge for the recovery code.
  let mfaDone = await strictSecondLogin.submitSecondStep({ recoveryCode });
  if (mfaDone === null) {
    assert.equal(strictSecondLogin.getSnapshot().error?.code, "invalid_mfa_challenge");
    assert.equal(strictSecondLogin.getSnapshot().phase, "identify");
    assert.equal(strictSecondLogin.getSnapshot().mfaChallenge, null);
    const freshChallenge = await strictSecondLogin.submitPassword(
      config.strictEmail,
      config.password,
    );
    assert.ok(freshChallenge !== null && freshChallenge.kind === "mfa_challenge");
    mfaDone = await strictSecondLogin.submitSecondStep({ recoveryCode });
  }
  assert.ok(mfaDone !== null && mfaDone.kind === "authenticated");
  assert.equal(strictSecondLogin.getSnapshot().phase, "authenticated");
  const strictMe2 = await strictClient.getMe();
  assert.equal(strictMe2.session_id, mfaDone.session.session_id);

  // 8. Full real RecoveryController flow (email OTP via loopback Resend -> password reset -> re-login).
  const recovery = new RecoveryController({
    client: openClient,
    tenantId: config.openTenantId,
    defaultLanguage: "en",
  });
  const otpStarted = await recovery.requestCode(config.openEmail);
  assert.ok(otpStarted !== null);
  assert.equal(recovery.getSnapshot().phase, "verify_code");
  assert.equal(otpStarted.mfa_credit, false);
  assert.ok(otpStarted.expires_in_secs > 0);

  const delivered = await waitForEmailCode(config.mailCaptureUrl, config.openEmail, 1);
  const otpVerified = await recovery.verifyCode(delivered.code);
  assert.ok(otpVerified !== null);
  assert.equal(otpVerified.verified, true);
  assert.equal(otpVerified.purpose, "account_recovery");
  assert.equal(otpVerified.satisfies_mfa, false);
  assert.equal(recovery.getSnapshot().phase, "set_password");

  // Breached password is refused and does not burn the recovery token.
  const breachedPassword = "every good boy deserves fudge";
  const breachedOk = await recovery.submitNewPassword(breachedPassword);
  assert.equal(breachedOk, false);
  assert.equal(recovery.getSnapshot().phase, "set_password");
  assert.equal(recovery.getSnapshot().error?.status, 400);
  assert.equal(recovery.getSnapshot().error?.code, "password_breached");
  assert.equal(JSON.stringify(recovery.getSnapshot().error).includes(breachedPassword), false);

  // Strong new password succeeds (204), revoking all old sessions.
  const newPassword = "amber bridge across quiet steppe";
  const resetOk = await recovery.submitNewPassword(newPassword);
  assert.equal(resetOk, true);
  assert.equal(recovery.getSnapshot().phase, "completed");

  await expectAuthApiError(() => openClient.getMe(), 401, "invalid_session", [newPassword]);
  await expectAuthApiError(() => openClient.refresh(), 401, "invalid_session", [newPassword]);

  // Old password no longer works; new password signs in cleanly.
  await expectAuthApiError(
    () =>
      openClient.loginWithPassword({
        tenant_id: config.openTenantId,
        identifier: config.openEmail,
        password: config.password,
      }),
    401,
    "invalid_credentials",
    [config.password],
  );

  const reloginFlow = new SignInController({
    client: openClient,
    tenantId: config.openTenantId,
    onAuthenticated: (session) => {
      openSession.accessToken = session.access_token;
    },
  });
  const relogin = await reloginFlow.submitPassword(config.openEmail, newPassword);
  assert.ok(relogin !== null && relogin.kind === "authenticated");

  // 9. Logout revokes the active session and subsequent /me and /refresh return 401.
  const logoutRes = await openClient.logout();
  assert.equal(logoutRes.revoked, true);
  assert.equal(logoutRes.revoked_sessions, 1);

  await expectAuthApiError(() => openClient.getMe(), 401, "invalid_session");
  await expectAuthApiError(() => openClient.refresh(), 401, "invalid_session");

  console.log("LIVE_REACT_E2E_OK");
}

await main();
