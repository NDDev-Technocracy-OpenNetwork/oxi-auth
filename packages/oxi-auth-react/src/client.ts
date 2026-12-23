import {
  AuthApiError,
  type AuthErrorCode,
  isScreenPinAttemptsCode,
  parseAttemptsLeft,
  parseRetryAfter,
} from "./errors.ts";
import { type AuthLocale, assertValidAuthLocale } from "./i18n.ts";
import type {
  AcceptInvitationOutcome,
  AcceptInvitationRequest,
  AcceptInvitationResponse,
  AccountSignInMethodsResponse,
  AddContactRequest,
  AddTrustedNetworkRequest,
  AssignRoleRequest,
  AuthStepOutcome,
  CancelErasureRequest,
  CanRequest,
  CanResponse,
  ContactResponse,
  CreatedIdResponse,
  CreateInvitationRequest,
  CreateRoleRequest,
  EditRoleRequest,
  EmailOtpStartRequest,
  EmailOtpStartResponse,
  EmailOtpVerifyRequest,
  EmailOtpVerifyResponse,
  ErasureStatusResponse,
  ExecuteMergeRequest,
  ExecuteSeparationRequest,
  InspectInvitationRequest,
  InvitationInspectResponse,
  InvitationListQuery,
  InvitationListResponse,
  InvitationResponse,
  LoginCodeRequest,
  LoginRequest,
  LoginResponse,
  LogoutRequest,
  LogoutResponse,
  MemberCardResponse,
  MemberListQuery,
  MemberListResponse,
  MeResponse,
  MergeConfirmationRequest,
  MergeConfirmationResponse,
  MergeHistoryResponse,
  MergeListQuery,
  MergePlanResponse,
  MergeResponse,
  MfaChallengeResponse,
  MfaCompleteRequest,
  MfaEmailStartRequest,
  MfaEmailStartResponse,
  MfaEnrollmentRequiredResponse,
  OAuthCallbackOutcome,
  OAuthCallbackRequest,
  OAuthLinkResponse,
  OAuthLoginResponse,
  OAuthStartRequest,
  OAuthStartResponse,
  OnboardMemberRequest,
  OnboardMemberResponse,
  OwnNameStartRequest,
  OwnNameStartResponse,
  PasskeyAuthFinishRequest,
  PasskeyAuthStartRequest,
  PasskeyAuthStartResponse,
  PasskeyRegisterFinishRequest,
  PasskeyRegisterFinishResponse,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  PersonalDataExportResponse,
  PhoneCodeStartRequest,
  PhoneCodeStartResponse,
  PhoneCodeVerifyRequest,
  PhoneCodeVerifyResponse,
  PlanMergeRequest,
  RecoverMemberContactRequest,
  RecoverMemberContactResponse,
  RecoveryCodeVerifyRequest,
  RecoveryCodeVerifyResponse,
  RecoveryPasswordRequest,
  RefreshRequest,
  RefreshResponse,
  RegisterTrustedComputerRequest,
  RemovalResult,
  RenewInvitationRequest,
  RequestErasureRequest,
  RightsResponse,
  RolesListResponse,
  SaveRegistrationRequest,
  ScreenPinResponse,
  SeparationPlanResponse,
  SeparationResponse,
  SessionsResponse,
  SetOnlyFromTrustedRequest,
  SetPersonalPermissionRequest,
  SetScreenPinRequest,
  SignInMethodsResponse,
  TelegramAuthRequest,
  TotpConfirmRequest,
  TotpEnrollResponse,
  TotpVerifyRequest,
  TotpVerifyResponse,
  TrustedComputerIssuedResponse,
  TrustedNetworkResponse,
  TrustedPlacesResponse,
  UnlockScreenRequest,
} from "./types.ts";

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface AuthClientConfig {
  /** Base URL of the `oxi-auth` router (empty string allowed for same-origin BFF paths). */
  readonly baseUrl: string;
  /** Fetch credentials policy. Defaults to `"include"` for BFF/HttpOnly refresh cookies. */
  readonly credentials?: RequestCredentials;
  /** Optional Bearer token supplier (access token or scoped enrollment token). */
  readonly getAccessToken?: () => string | null | undefined;
  /** Optional organization UUID supplier sent in `x-tenant-id`. */
  readonly getTenantId?: () => string | null | undefined;
  /**
   * Optional known-device mark supplier sent in `x-oxi-device` for non-cookie clients.
   * Return `""` on the first request when no mark is stored yet so the server replies with
   * a fresh `x-oxi-device` header instead of a `Set-Cookie`.
   */
  readonly getDeviceMark?: () => string | null | undefined;
  /** Optional callback receiving updated `x-oxi-device` marks returned by the server. */
  readonly onDeviceMark?: (mark: string) => void;
  /** Optional revocable trusted-computer token supplier sent in `x-oxi-computer`. */
  readonly getTrustedComputerToken?: () => string | null | undefined;
  /** Optional static UI/mail language tag sent in `Accept-Language` and omitted `language` fields. */
  readonly locale?: AuthLocale | string;
  /** Optional dynamic UI/mail language supplier (`"ru"`, `"kk"`, `"en"` or BCP-47 tag). */
  readonly getLocale?: () => AuthLocale | string | null | undefined;
  /** Custom headers sent with every request. */
  readonly defaultHeaders?: Readonly<Record<string, string>>;
  /** Injectable Fetch API implementation for tests or SSR. */
  readonly fetch?: FetchLike;
}

export interface RequestOptions {
  readonly accessToken?: string;
  readonly tenantId?: string;
  readonly locale?: AuthLocale | string;
  readonly signal?: AbortSignal;
  readonly headers?: Readonly<Record<string, string>>;
}

interface RawResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly json: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeBaseUrl(baseUrl: string): string {
  let end = baseUrl.length;
  while (end > 0 && baseUrl[end - 1] === "/") {
    end--;
  }
  return baseUrl.slice(0, end);
}

function buildQuery(params: Readonly<Record<string, string | number | undefined>>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded.length > 0 ? `?${encoded}` : "";
}

function parseErrorCode(body: unknown, status: number): AuthErrorCode {
  if (isRecord(body)) {
    const code = body.error;
    if (typeof code === "string" && code.length > 0) {
      return code;
    }
  }
  if (status === 429) {
    return "rate_limited";
  }
  if (status === 423) {
    return "session_locked";
  }
  return "unexpected_response";
}

function decodeAuthStepOutcome(status: number, body: unknown): AuthStepOutcome {
  if (!isRecord(body)) {
    throw new AuthApiError({ code: "unexpected_response", status });
  }
  if (body.mfa_required === true) {
    return {
      kind: "mfa_challenge",
      challenge: body as unknown as MfaChallengeResponse,
    };
  }
  if (body.mfa_enrollment_required === true) {
    return {
      kind: "mfa_enrollment_required",
      enrollment: body as unknown as MfaEnrollmentRequiredResponse,
    };
  }
  if (typeof body.access_token === "string") {
    return {
      kind: "authenticated",
      session: body as unknown as LoginResponse,
    };
  }
  throw new AuthApiError({ code: "unexpected_response", status });
}

function decodeRemovalResult(status: number, body: unknown): RemovalResult {
  if (status === 202 && isRecord(body) && typeof body.leaves_at === "string") {
    return { status: "scheduled", leavesAt: body.leaves_at };
  }
  return { status: "removed" };
}

/**
 * Typed HTTP client for `oxi-auth` human-facing flows.
 *
 * Covers the OpenAPI 3.1 endpoints (sign-in, MFA, passkeys, OAuth/Telegram,
 * email OTP, recovery, contacts, screen PIN, trusted places, rights/roles, record merges,
 * and erasure). Supports cookie/BFF sessions (`credentials: "include"`) and Bearer tokens.
 */
export class AuthClient {
  private readonly baseUrl: string;
  private readonly credentials: RequestCredentials;
  private readonly getAccessToken: (() => string | null | undefined) | undefined;
  private readonly getTenantId: (() => string | null | undefined) | undefined;
  private readonly getDeviceMark: (() => string | null | undefined) | undefined;
  private readonly onDeviceMark: ((mark: string) => void) | undefined;
  private readonly getTrustedComputerToken: (() => string | null | undefined) | undefined;
  private readonly locale: string | undefined;
  private readonly getLocale: (() => AuthLocale | string | null | undefined) | undefined;
  private readonly defaultHeaders: Readonly<Record<string, string>> | undefined;
  private readonly fetchImpl: FetchLike;

  constructor(config: AuthClientConfig) {
    this.baseUrl = normalizeBaseUrl(config.baseUrl);
    this.credentials = config.credentials ?? "include";
    this.getAccessToken = config.getAccessToken;
    this.getTenantId = config.getTenantId;
    this.getDeviceMark = config.getDeviceMark;
    this.onDeviceMark = config.onDeviceMark;
    this.getTrustedComputerToken = config.getTrustedComputerToken;
    this.locale = config.locale !== undefined ? assertValidAuthLocale(config.locale) : undefined;
    this.getLocale = config.getLocale;
    this.defaultHeaders = config.defaultHeaders;
    this.fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /** Return the currently active language tag configured on this client, if any. */
  getActiveLocale(): string | undefined {
    return this.resolveLocale();
  }

  private resolveLocale(options?: RequestOptions): string | undefined {
    const raw = options?.locale ?? this.getLocale?.() ?? this.locale;
    if (raw === undefined || raw === null) {
      return undefined;
    }
    return assertValidAuthLocale(raw);
  }

  private withDefaultLanguage<T extends { readonly language?: string | null }>(
    req: T,
    options?: RequestOptions,
  ): T {
    if (req.language !== undefined) {
      return req;
    }
    const locale = this.resolveLocale(options);
    if (locale === undefined) {
      return req;
    }
    return { ...req, language: locale };
  }

  private async request(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
    options?: RequestOptions,
  ): Promise<RawResponse> {
    const headers = new Headers();
    headers.set("accept", "application/json");
    if (this.defaultHeaders !== undefined) {
      for (const [k, v] of Object.entries(this.defaultHeaders)) {
        headers.set(k, v);
      }
    }

    const token = options?.accessToken ?? this.getAccessToken?.();
    if (token !== undefined && token !== null && token.length > 0) {
      headers.set("authorization", token.startsWith("Bearer ") ? token : `Bearer ${token}`);
    }

    const tenantId = options?.tenantId ?? this.getTenantId?.();
    if (tenantId !== undefined && tenantId !== null && tenantId.length > 0) {
      headers.set("x-tenant-id", tenantId);
    }

    const deviceMark = this.getDeviceMark?.();
    if (deviceMark !== undefined && deviceMark !== null) {
      headers.set("x-oxi-device", deviceMark);
    }

    const trustedComputer = this.getTrustedComputerToken?.();
    if (trustedComputer !== undefined && trustedComputer !== null && trustedComputer.length > 0) {
      headers.set("x-oxi-computer", trustedComputer);
    }

    const locale = this.resolveLocale(options);
    if (locale !== undefined) {
      headers.set("accept-language", locale);
    }

    if (options?.headers !== undefined) {
      for (const [k, v] of Object.entries(options.headers)) {
        headers.set(k, v);
      }
    }

    const init: RequestInit = {
      method,
      headers,
      credentials: this.credentials,
    };
    if (options?.signal !== undefined) {
      init.signal = options.signal;
    }
    if (body !== undefined) {
      headers.set("content-type", "application/json");
      init.body = JSON.stringify(body);
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new AuthApiError({ code: "aborted", status: 0 });
      }
      throw new AuthApiError({ code: "network_error", status: 0 });
    }

    let parsed: unknown = null;
    if (response.status !== 204) {
      const text = await response.text();
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text) as unknown;
        } catch {
          parsed = null;
        }
      }
    }

    if (!response.ok) {
      const code = parseErrorCode(parsed, response.status);
      const retryAfterSecs = parseRetryAfter(response.headers.get("retry-after"));
      const attemptsLeft =
        isScreenPinAttemptsCode(code) && isRecord(parsed) ? parseAttemptsLeft(parsed) : undefined;
      const errInit: {
        code: AuthErrorCode;
        status: number;
        retryAfterSecs?: number;
        attemptsLeft?: number;
      } = {
        code,
        status: response.status,
      };
      if (retryAfterSecs !== undefined) {
        errInit.retryAfterSecs = retryAfterSecs;
      }
      if (attemptsLeft !== undefined) {
        errInit.attemptsLeft = attemptsLeft;
      }
      throw new AuthApiError(errInit);
    }

    const returnedDeviceMark = response.headers.get("x-oxi-device");
    if (returnedDeviceMark !== null && returnedDeviceMark.length > 0) {
      this.onDeviceMark?.(returnedDeviceMark);
    }

    return {
      status: response.status,
      headers: response.headers,
      json: parsed,
    };
  }

  private async requestJson<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
    options?: RequestOptions,
  ): Promise<T> {
    const res = await this.request(method, path, body, options);
    if (res.json === null) {
      throw new AuthApiError({ code: "unexpected_response", status: res.status });
    }
    return res.json as T;
  }

  /* ------------------------------ Sign-in -------------------------------- */

  getSignInMethods(options?: RequestOptions): Promise<SignInMethodsResponse> {
    return this.requestJson("GET", "/v1/auth/sign-in/methods", undefined, options);
  }

  async loginWithPassword(req: LoginRequest, options?: RequestOptions): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/login", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  async loginWithCode(req: LoginCodeRequest, options?: RequestOptions): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/login/code", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  async startOwnNameSignIn(
    way: string,
    req: OwnNameStartRequest,
    options?: RequestOptions,
  ): Promise<OwnNameStartResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/own/${encodeURIComponent(way)}/start`,
      this.withDefaultLanguage(req, options),
      options,
    );
  }

  async startEmailOtp(
    req: EmailOtpStartRequest,
    options?: RequestOptions,
  ): Promise<EmailOtpStartResponse> {
    return this.requestJson(
      "POST",
      "/v1/auth/email-otp/start",
      this.withDefaultLanguage(req, options),
      options,
    );
  }

  verifyEmailOtp(
    req: EmailOtpVerifyRequest,
    options?: RequestOptions,
  ): Promise<EmailOtpVerifyResponse> {
    return this.requestJson("POST", "/v1/auth/email-otp/verify", req, options);
  }

  async startPhoneCode(
    req: PhoneCodeStartRequest,
    options?: RequestOptions,
  ): Promise<PhoneCodeStartResponse> {
    return this.requestJson(
      "POST",
      "/v1/auth/phone-code/start",
      this.withDefaultLanguage(req, options),
      options,
    );
  }

  async verifyPhoneCodeSignIn(
    req: PhoneCodeVerifyRequest,
    options?: RequestOptions,
  ): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/phone-code/verify", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  verifyPhoneCode(
    req: PhoneCodeVerifyRequest,
    options?: RequestOptions,
  ): Promise<PhoneCodeVerifyResponse> {
    return this.requestJson("POST", "/v1/auth/phone-code/verify", req, options);
  }

  async startMfaEmail(
    req: MfaEmailStartRequest,
    options?: RequestOptions,
  ): Promise<MfaEmailStartResponse> {
    return this.requestJson(
      "POST",
      "/v1/auth/mfa/email/start",
      this.withDefaultLanguage(req, options),
      options,
    );
  }

  async completeMfa(req: MfaCompleteRequest, options?: RequestOptions): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/mfa/complete", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  enrollTotp(options?: RequestOptions): Promise<TotpEnrollResponse> {
    return this.requestJson("POST", "/v1/auth/totp/enroll", {}, options);
  }

  confirmTotp(req: TotpConfirmRequest, options?: RequestOptions): Promise<TotpVerifyResponse> {
    return this.requestJson("POST", "/v1/auth/totp/confirm", req, options);
  }

  verifyTotp(req: TotpVerifyRequest, options?: RequestOptions): Promise<TotpVerifyResponse> {
    return this.requestJson("POST", "/v1/auth/totp/verify", req, options);
  }

  verifyRecoveryCode(
    req: RecoveryCodeVerifyRequest,
    options?: RequestOptions,
  ): Promise<RecoveryCodeVerifyResponse> {
    return this.requestJson("POST", "/v1/auth/totp/recovery", req, options);
  }

  startPasskeyAuth(
    req: PasskeyAuthStartRequest,
    options?: RequestOptions,
  ): Promise<PasskeyAuthStartResponse> {
    return this.requestJson("POST", "/v1/auth/passkeys/auth/start", req, options);
  }

  async finishPasskeyAuth(
    req: PasskeyAuthFinishRequest,
    options?: RequestOptions,
  ): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/passkeys/auth/finish", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  startPasskeyRegister(
    req: PasskeyRegisterStartRequest = {},
    options?: RequestOptions,
  ): Promise<PasskeyRegisterStartResponse> {
    return this.requestJson("POST", "/v1/auth/passkeys/register/start", req, options);
  }

  finishPasskeyRegister(
    req: PasskeyRegisterFinishRequest,
    options?: RequestOptions,
  ): Promise<PasskeyRegisterFinishResponse> {
    return this.requestJson("POST", "/v1/auth/passkeys/register/finish", req, options);
  }

  startOAuth(req: OAuthStartRequest, options?: RequestOptions): Promise<OAuthStartResponse> {
    return this.requestJson("POST", "/v1/auth/oauth/start", req, options);
  }

  async completeOAuthCallback(
    req: OAuthCallbackRequest,
    options?: RequestOptions,
  ): Promise<OAuthCallbackOutcome> {
    const res = await this.request("POST", "/v1/auth/oauth/callback", req, options);
    if (isRecord(res.json) && res.json.linked === true) {
      return { kind: "linked", link: res.json as unknown as OAuthLinkResponse };
    }
    const outcome = decodeAuthStepOutcome(res.status, res.json);
    if (outcome.kind === "authenticated") {
      return { kind: "authenticated", session: res.json as unknown as OAuthLoginResponse };
    }
    return outcome;
  }

  async authenticateTelegram(
    req: TelegramAuthRequest,
    options?: RequestOptions,
  ): Promise<AuthStepOutcome> {
    const res = await this.request("POST", "/v1/auth/oauth/telegram", req, options);
    return decodeAuthStepOutcome(res.status, res.json);
  }

  /* --------------------------- Trusted Places ---------------------------- */

  getTrustedPlaces(options?: RequestOptions): Promise<TrustedPlacesResponse> {
    return this.requestJson("GET", "/v1/auth/trusted-places", undefined, options);
  }

  addTrustedNetwork(
    req: AddTrustedNetworkRequest,
    options?: RequestOptions,
  ): Promise<TrustedNetworkResponse> {
    return this.requestJson("POST", "/v1/auth/trusted-places/networks", req, options);
  }

  async revokeTrustedNetwork(networkId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/trusted-places/networks/${encodeURIComponent(networkId)}`,
      undefined,
      options,
    );
  }

  registerTrustedComputer(
    req: RegisterTrustedComputerRequest,
    options?: RequestOptions,
  ): Promise<TrustedComputerIssuedResponse> {
    return this.requestJson("POST", "/v1/auth/trusted-places/computers", req, options);
  }

  async revokeTrustedComputer(computerId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/trusted-places/computers/${encodeURIComponent(computerId)}`,
      undefined,
      options,
    );
  }

  async setMemberOnlyFromTrusted(
    personId: string,
    req: SetOnlyFromTrustedRequest,
    options?: RequestOptions,
  ): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/trusted-places/members/${encodeURIComponent(personId)}`,
      req,
      options,
    );
  }

  /* ---------------------- Recovery & Contacts ---------------------------- */

  async resetRecoveryPassword(
    req: RecoveryPasswordRequest,
    options?: RequestOptions,
  ): Promise<void> {
    await this.request("POST", "/v1/auth/recovery/password", req, options);
  }

  listContacts(options?: RequestOptions): Promise<readonly ContactResponse[]> {
    return this.requestJson("GET", "/v1/auth/contacts", undefined, options);
  }

  addEmailContact(req: AddContactRequest, options?: RequestOptions): Promise<ContactResponse> {
    return this.requestJson("POST", "/v1/auth/contacts/email", req, options);
  }

  async makeContactPrimary(contactId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/contacts/${encodeURIComponent(contactId)}/primary`,
      undefined,
      options,
    );
  }

  async removeContact(contactId: string, options?: RequestOptions): Promise<RemovalResult> {
    const res = await this.request(
      "DELETE",
      `/v1/auth/contacts/${encodeURIComponent(contactId)}`,
      undefined,
      options,
    );
    return decodeRemovalResult(res.status, res.json);
  }

  async cancelContactRemoval(contactId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/contacts/${encodeURIComponent(contactId)}/cancel-removal`,
      undefined,
      options,
    );
  }

  /* -------------- Sessions, Screen PIN, Sign-In Methods ------------------ */

  getMe(options?: RequestOptions): Promise<MeResponse> {
    return this.requestJson("GET", "/v1/auth/me", undefined, options);
  }

  refresh(req: RefreshRequest = {}, options?: RequestOptions): Promise<RefreshResponse> {
    return this.requestJson("POST", "/v1/auth/refresh", req, options);
  }

  async lockScreen(options?: RequestOptions): Promise<void> {
    await this.request("POST", "/v1/auth/screen-pin/lock", undefined, options);
  }

  async unlockScreen(req: UnlockScreenRequest, options?: RequestOptions): Promise<void> {
    await this.request("POST", "/v1/auth/screen-pin/unlock", req, options);
  }

  listSessions(options?: RequestOptions): Promise<SessionsResponse> {
    return this.requestJson("GET", "/v1/auth/sessions", undefined, options);
  }

  logout(req: LogoutRequest = {}, options?: RequestOptions): Promise<LogoutResponse> {
    return this.requestJson("POST", "/v1/auth/logout", req, options);
  }

  getScreenPin(options?: RequestOptions): Promise<ScreenPinResponse> {
    return this.requestJson("GET", "/v1/auth/screen-pin", undefined, options);
  }

  async setScreenPin(req: SetScreenPinRequest, options?: RequestOptions): Promise<void> {
    await this.request("POST", "/v1/auth/screen-pin/set", req, options);
  }

  async removeScreenPin(options?: RequestOptions): Promise<void> {
    await this.request("POST", "/v1/auth/screen-pin/remove", undefined, options);
  }

  listAccountSignInMethods(options?: RequestOptions): Promise<AccountSignInMethodsResponse> {
    return this.requestJson("GET", "/v1/auth/sign-in-methods", undefined, options);
  }

  async removeExternalAccount(accountId: string, options?: RequestOptions): Promise<RemovalResult> {
    const res = await this.request(
      "DELETE",
      `/v1/auth/sign-in-methods/external/${encodeURIComponent(accountId)}`,
      undefined,
      options,
    );
    return decodeRemovalResult(res.status, res.json);
  }

  async cancelExternalAccountRemoval(accountId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/sign-in-methods/external/${encodeURIComponent(accountId)}/cancel-removal`,
      undefined,
      options,
    );
  }

  async removePasskey(passkeyId: string, options?: RequestOptions): Promise<RemovalResult> {
    const res = await this.request(
      "DELETE",
      `/v1/auth/sign-in-methods/passkeys/${encodeURIComponent(passkeyId)}`,
      undefined,
      options,
    );
    return decodeRemovalResult(res.status, res.json);
  }

  async removeTotp(options?: RequestOptions): Promise<RemovalResult> {
    const res = await this.request("DELETE", "/v1/auth/sign-in-methods/totp", undefined, options);
    return decodeRemovalResult(res.status, res.json);
  }

  /* -------------- Members & Invitations ------------- */

  listMembers(query: MemberListQuery = {}, options?: RequestOptions): Promise<MemberListResponse> {
    const qs = buildQuery({
      place_id: query.place_id,
      status: query.status,
      after: query.after,
      limit: query.limit,
    });
    return this.requestJson("GET", `/v1/auth/members${qs}`, undefined, options);
  }

  getMemberCard(membershipId: string, options?: RequestOptions): Promise<MemberCardResponse> {
    return this.requestJson(
      "GET",
      `/v1/auth/members/${encodeURIComponent(membershipId)}`,
      undefined,
      options,
    );
  }

  onboardMember(
    req: OnboardMemberRequest,
    options?: RequestOptions,
  ): Promise<OnboardMemberResponse> {
    return this.requestJson("POST", "/v1/auth/members/onboard", req, options);
  }

  async suspendMember(membershipId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/suspend`,
      undefined,
      options,
    );
  }

  async resumeMember(membershipId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/resume`,
      undefined,
      options,
    );
  }

  async endMember(membershipId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/end`,
      undefined,
      options,
    );
  }

  async signOutMember(membershipId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/sign-out`,
      undefined,
      options,
    );
  }

  recoverMemberContact(
    membershipId: string,
    req: RecoverMemberContactRequest,
    options?: RequestOptions,
  ): Promise<RecoverMemberContactResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/recover-contact`,
      req,
      options,
    );
  }

  async confirmMemberRecovery(membershipId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "POST",
      `/v1/auth/members/${encodeURIComponent(membershipId)}/confirm-recovery`,
      undefined,
      options,
    );
  }

  listInvitations(
    query: InvitationListQuery = {},
    options?: RequestOptions,
  ): Promise<InvitationListResponse> {
    const qs = buildQuery({ place_id: query.place_id });
    return this.requestJson("GET", `/v1/auth/invitations${qs}`, undefined, options);
  }

  createInvitation(
    req: CreateInvitationRequest,
    options?: RequestOptions,
  ): Promise<InvitationResponse> {
    return this.requestJson("POST", "/v1/auth/invitations", req, options);
  }

  renewInvitation(
    invitationId: string,
    req: RenewInvitationRequest = {},
    options?: RequestOptions,
  ): Promise<InvitationResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/invitations/${encodeURIComponent(invitationId)}/renew`,
      req,
      options,
    );
  }

  async revokeInvitation(invitationId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/invitations/${encodeURIComponent(invitationId)}`,
      undefined,
      options,
    );
  }

  inspectInvitation(
    req: InspectInvitationRequest,
    options?: RequestOptions,
  ): Promise<InvitationInspectResponse> {
    return this.requestJson("POST", "/v1/auth/invitations/inspect", req, options);
  }

  saveRegistration(
    req: SaveRegistrationRequest,
    options?: RequestOptions,
  ): Promise<InvitationInspectResponse> {
    return this.requestJson("POST", "/v1/auth/invitations/registration", req, options);
  }

  async acceptInvitation(
    req: AcceptInvitationRequest,
    options?: RequestOptions,
  ): Promise<AcceptInvitationOutcome> {
    const res = await this.request("POST", "/v1/auth/invitations/accept", req, options);
    if (!isRecord(res.json)) {
      throw new AuthApiError({ code: "unexpected_response", status: res.status });
    }
    if (res.json.mfa_required === true) {
      return {
        kind: "mfa_challenge",
        challenge: res.json as unknown as MfaChallengeResponse,
      };
    }
    if (res.json.mfa_enrollment_required === true) {
      return {
        kind: "mfa_enrollment_required",
        enrollment: res.json as unknown as MfaEnrollmentRequiredResponse,
      };
    }
    return {
      kind: "accepted",
      response: res.json as unknown as AcceptInvitationResponse,
    };
  }

  /* ------------------------- Rights & Roles ------------------------------ */

  getMyRights(placeId?: string, options?: RequestOptions): Promise<RightsResponse> {
    const qs = buildQuery({ place_id: placeId });
    return this.requestJson("GET", `/v1/auth/rights${qs}`, undefined, options);
  }

  checkCan(req: CanRequest, options?: RequestOptions): Promise<CanResponse> {
    return this.requestJson("POST", "/v1/auth/can", req, options);
  }

  listRoles(placeId?: string, options?: RequestOptions): Promise<RolesListResponse> {
    const qs = buildQuery({ place_id: placeId });
    return this.requestJson("GET", `/v1/auth/roles${qs}`, undefined, options);
  }

  createRole(req: CreateRoleRequest, options?: RequestOptions): Promise<CreatedIdResponse> {
    return this.requestJson("POST", "/v1/auth/roles/create", req, options);
  }

  async editRole(roleId: string, req: EditRoleRequest, options?: RequestOptions): Promise<void> {
    await this.request("PATCH", `/v1/auth/roles/${encodeURIComponent(roleId)}`, req, options);
  }

  async retireRole(roleId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/roles/${encodeURIComponent(roleId)}`,
      undefined,
      options,
    );
  }

  assignRole(req: AssignRoleRequest, options?: RequestOptions): Promise<CreatedIdResponse> {
    return this.requestJson("POST", "/v1/auth/roles/assignments", req, options);
  }

  async revokeAssignment(assignmentId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/roles/assignments/${encodeURIComponent(assignmentId)}`,
      undefined,
      options,
    );
  }

  setPersonalPermission(
    req: SetPersonalPermissionRequest,
    options?: RequestOptions,
  ): Promise<CreatedIdResponse> {
    return this.requestJson("POST", "/v1/auth/roles/personal", req, options);
  }

  async liftPersonalPermission(personalId: string, options?: RequestOptions): Promise<void> {
    await this.request(
      "DELETE",
      `/v1/auth/roles/personal/${encodeURIComponent(personalId)}`,
      undefined,
      options,
    );
  }

  /* ------------------------ Record Merges -------------------------- */

  planMerge(req: PlanMergeRequest, options?: RequestOptions): Promise<MergePlanResponse> {
    return this.requestJson("POST", "/v1/auth/merges/plan", req, options);
  }

  async requestMergeConfirmation(
    req: MergeConfirmationRequest,
    options?: RequestOptions,
  ): Promise<MergeConfirmationResponse> {
    return this.requestJson(
      "POST",
      "/v1/auth/merges/confirmation",
      this.withDefaultLanguage(req, options),
      options,
    );
  }

  listMerges(query: MergeListQuery = {}, options?: RequestOptions): Promise<MergeHistoryResponse> {
    const qs = buildQuery({ person: query.person });
    return this.requestJson("GET", `/v1/auth/merges${qs}`, undefined, options);
  }

  executeMerge(req: ExecuteMergeRequest, options?: RequestOptions): Promise<MergeResponse> {
    return this.requestJson("POST", "/v1/auth/merges", req, options);
  }

  planSeparation(mergeId: string, options?: RequestOptions): Promise<SeparationPlanResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/merges/${encodeURIComponent(mergeId)}/separation/plan`,
      undefined,
      options,
    );
  }

  executeSeparation(
    mergeId: string,
    req: ExecuteSeparationRequest,
    options?: RequestOptions,
  ): Promise<SeparationResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/merges/${encodeURIComponent(mergeId)}/separation`,
      req,
      options,
    );
  }

  /* ------------------ Privacy, Erasure & Data Export --------------------- */

  requestErasure(
    req: RequestErasureRequest = {},
    options?: RequestOptions,
  ): Promise<ErasureStatusResponse> {
    return this.requestJson("POST", "/v1/auth/privacy/erasure", req, options);
  }

  getErasureStatus(erasureId: string, options?: RequestOptions): Promise<ErasureStatusResponse> {
    return this.requestJson(
      "GET",
      `/v1/auth/privacy/erasure/${encodeURIComponent(erasureId)}`,
      undefined,
      options,
    );
  }

  cancelErasure(
    erasureId: string,
    req: CancelErasureRequest = {},
    options?: RequestOptions,
  ): Promise<ErasureStatusResponse> {
    return this.requestJson(
      "POST",
      `/v1/auth/privacy/erasure/${encodeURIComponent(erasureId)}/cancel`,
      req,
      options,
    );
  }

  exportPersonalData(options?: RequestOptions): Promise<PersonalDataExportResponse> {
    return this.requestJson("GET", "/v1/auth/privacy/export", undefined, options);
  }
}
