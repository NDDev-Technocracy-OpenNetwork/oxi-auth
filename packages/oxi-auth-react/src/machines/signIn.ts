import type { AuthClient } from "../client.ts";
import {
  AuthApiError,
  type AuthFlowError,
  isScreenPinAttemptsCode,
  toAuthFlowError,
} from "../errors.ts";
import type {
  AuthStepOutcome,
  ClientKind,
  FirstStep,
  LoginResponse,
  MfaChallengeResponse,
  MfaEmailStartResponse,
  MfaEnrollmentRequiredResponse,
  OAuthCallbackOutcome,
  PasskeyAuthStartResponse,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  SignInMethodsResponse,
  TotpEnrollResponse,
  TrustedPlacesResponse,
} from "../types.ts";
import { StateStore } from "./store.ts";

export type SignInPhase =
  | "loading_methods"
  | "identify"
  | "code_sent"
  | "passkey_pending"
  | "oauth_redirect"
  | "second_step"
  | "mfa_enrollment_required"
  | "screen_locked"
  | "trusted_place_blocked"
  | "recovery_pending"
  | "authenticated";

export interface ActiveCodeChallenge {
  readonly challengeId: string;
  readonly expiresInSecs: number;
  readonly via: "email_code" | "own" | "phone_code";
  readonly way?: string;
  readonly maskedEmail?: string;
}

export interface ActiveOAuthRedirect {
  readonly providerId: string;
  readonly authorizationUrl: string;
  readonly state: string;
}

export interface SignInState {
  readonly phase: SignInPhase;
  readonly busy: boolean;
  readonly error: AuthFlowError | null;
  readonly methods: SignInMethodsResponse | null;
  readonly selectedWay: FirstStep | null;
  readonly rememberDevice: boolean;
  readonly codeChallenge: ActiveCodeChallenge | null;
  readonly passkeyChallenge: PasskeyAuthStartResponse | null;
  readonly oauthRedirect: ActiveOAuthRedirect | null;
  readonly mfaChallenge: MfaChallengeResponse | null;
  readonly mfaEmailChallenge: MfaEmailStartResponse | null;
  readonly mfaEnrollment: MfaEnrollmentRequiredResponse | null;
  readonly totpEnrollment: TotpEnrollResponse | null;
  readonly passkeyRegistration: PasskeyRegisterStartResponse | null;
  readonly pinAttemptsLeft: number | null;
  readonly trustedPlaces: TrustedPlacesResponse | null;
  readonly session: LoginResponse | null;
  readonly screenUnlocked: boolean;
  readonly passwordChangeAdvised: boolean;
}

export type SignInAction =
  | { readonly type: "set_busy"; readonly busy: boolean }
  | { readonly type: "clear_error" }
  | { readonly type: "methods_loaded"; readonly methods: SignInMethodsResponse }
  | { readonly type: "select_way"; readonly way: FirstStep }
  | { readonly type: "set_remember_device"; readonly remember: boolean }
  | { readonly type: "code_started"; readonly challenge: ActiveCodeChallenge }
  | { readonly type: "passkey_started"; readonly challenge: PasskeyAuthStartResponse }
  | { readonly type: "oauth_started"; readonly redirect: ActiveOAuthRedirect }
  | { readonly type: "mfa_challenge"; readonly challenge: MfaChallengeResponse }
  | { readonly type: "mfa_email_started"; readonly challenge: MfaEmailStartResponse }
  | { readonly type: "mfa_enrollment_required"; readonly enrollment: MfaEnrollmentRequiredResponse }
  | { readonly type: "totp_enrolled"; readonly enrollment: TotpEnrollResponse }
  | { readonly type: "passkey_register_started"; readonly challenge: PasskeyRegisterStartResponse }
  | { readonly type: "authenticated"; readonly session: LoginResponse }
  | { readonly type: "screen_locked"; readonly error: AuthFlowError | null }
  | { readonly type: "screen_unlocked" }
  | { readonly type: "trusted_places_loaded"; readonly trustedPlaces: TrustedPlacesResponse }
  | { readonly type: "failed"; readonly error: AuthFlowError }
  | { readonly type: "back_to_identify" };

export function createInitialSignInState(): SignInState {
  return {
    phase: "loading_methods",
    busy: false,
    error: null,
    methods: null,
    selectedWay: null,
    rememberDevice: false,
    codeChallenge: null,
    passkeyChallenge: null,
    oauthRedirect: null,
    mfaChallenge: null,
    mfaEmailChallenge: null,
    mfaEnrollment: null,
    totpEnrollment: null,
    passkeyRegistration: null,
    pinAttemptsLeft: null,
    trustedPlaces: null,
    session: null,
    screenUnlocked: false,
    passwordChangeAdvised: false,
  };
}

export function signInReducer(state: SignInState, action: SignInAction): SignInState {
  switch (action.type) {
    case "set_busy":
      return {
        ...state,
        busy: action.busy,
        error: action.busy ? null : state.error,
      };
    case "clear_error":
      return { ...state, error: null };
    case "methods_loaded": {
      const firstWay = action.methods.ways[0] ?? null;
      const keepSelected =
        state.selectedWay !== null && action.methods.ways.includes(state.selectedWay);
      return {
        ...state,
        phase: state.phase === "loading_methods" ? "identify" : state.phase,
        busy: false,
        error: null,
        methods: action.methods,
        selectedWay: keepSelected ? state.selectedWay : firstWay,
        rememberDevice: action.methods.remember_by_default,
      };
    }
    case "select_way":
      return { ...state, selectedWay: action.way, error: null };
    case "set_remember_device":
      return { ...state, rememberDevice: action.remember };
    case "code_started":
      return {
        ...state,
        phase: "code_sent",
        busy: false,
        error: null,
        codeChallenge: action.challenge,
      };
    case "passkey_started":
      return {
        ...state,
        phase: "passkey_pending",
        busy: false,
        error: null,
        passkeyChallenge: action.challenge,
      };
    case "oauth_started":
      return {
        ...state,
        phase: "oauth_redirect",
        busy: false,
        error: null,
        oauthRedirect: action.redirect,
      };
    case "mfa_challenge":
      return {
        ...state,
        phase: "second_step",
        busy: false,
        error: null,
        mfaChallenge: action.challenge,
        mfaEmailChallenge: null,
        passwordChangeAdvised: action.challenge.password_change_advised ?? false,
      };
    case "mfa_email_started":
      return {
        ...state,
        busy: false,
        error: null,
        mfaEmailChallenge: action.challenge,
      };
    case "mfa_enrollment_required":
      return {
        ...state,
        phase: "mfa_enrollment_required",
        busy: false,
        error: null,
        mfaEnrollment: action.enrollment,
        totpEnrollment: null,
        passkeyRegistration: null,
        passwordChangeAdvised: action.enrollment.password_change_advised ?? false,
      };
    case "totp_enrolled":
      return {
        ...state,
        busy: false,
        error: null,
        totpEnrollment: action.enrollment,
      };
    case "passkey_register_started":
      return {
        ...state,
        busy: false,
        error: null,
        passkeyRegistration: action.challenge,
      };
    case "authenticated":
      return {
        ...state,
        phase: "authenticated",
        busy: false,
        error: null,
        session: action.session,
        passwordChangeAdvised:
          action.session.password_change_advised ?? state.passwordChangeAdvised,
        codeChallenge: null,
        passkeyChallenge: null,
        mfaChallenge: null,
        mfaEmailChallenge: null,
        mfaEnrollment: null,
        totpEnrollment: null,
        passkeyRegistration: null,
        pinAttemptsLeft: null,
      };
    case "screen_locked":
      return {
        ...state,
        phase: "screen_locked",
        busy: false,
        error: action.error,
        pinAttemptsLeft: action.error?.attemptsLeft ?? state.pinAttemptsLeft,
      };
    case "screen_unlocked":
      return {
        ...state,
        phase: state.session !== null ? "authenticated" : "identify",
        busy: false,
        error: null,
        pinAttemptsLeft: null,
        screenUnlocked: true,
      };
    case "trusted_places_loaded":
      return {
        ...state,
        busy: false,
        error: null,
        trustedPlaces: action.trustedPlaces,
      };
    case "failed": {
      let nextPhase: SignInPhase = state.phase === "loading_methods" ? "identify" : state.phase;
      let nextMfaChallenge = state.mfaChallenge;
      let nextMfaEmailChallenge = state.mfaEmailChallenge;
      if (
        action.error.status === 423 ||
        action.error.code === "session_locked" ||
        isScreenPinAttemptsCode(action.error.code)
      ) {
        nextPhase = "screen_locked";
      } else if (action.error.status === 403 && action.error.code === "not_from_trusted_place") {
        nextPhase = "trusted_place_blocked";
      } else if (action.error.status === 403 && action.error.code === "recovery_pending") {
        nextPhase = "recovery_pending";
      } else if (action.error.code === "invalid_mfa_challenge") {
        nextPhase = "identify";
        nextMfaChallenge = null;
        nextMfaEmailChallenge = null;
      }
      return {
        ...state,
        phase: nextPhase,
        busy: false,
        error: action.error,
        mfaChallenge: nextMfaChallenge,
        mfaEmailChallenge: nextMfaEmailChallenge,
        pinAttemptsLeft: isScreenPinAttemptsCode(action.error.code)
          ? (action.error.attemptsLeft ?? state.pinAttemptsLeft)
          : state.pinAttemptsLeft,
      };
    }
    case "back_to_identify":
      return {
        ...state,
        phase: "identify",
        busy: false,
        error: null,
        codeChallenge: null,
        passkeyChallenge: null,
        oauthRedirect: null,
        mfaChallenge: null,
        mfaEmailChallenge: null,
        mfaEnrollment: null,
        totpEnrollment: null,
        passkeyRegistration: null,
        pinAttemptsLeft: null,
      };
  }
}

export interface SignInFlowOptions {
  readonly client: AuthClient;
  readonly tenantId: string;
  readonly clientKind?: ClientKind;
  readonly clientId?: string;
  readonly defaultLanguage?: string;
  /** Optional dynamic default language supplier (for example from live `AuthUiProvider` locale). */
  readonly getDefaultLanguage?: () => string | undefined;
  readonly onAuthenticated?: (session: LoginResponse) => void;
}

export interface SecondStepSubmitInput {
  readonly code?: string;
  readonly recoveryCode?: string;
  readonly password?: string;
  readonly emailCode?: string;
}

/**
 * Headless state controller for the sign-in screen, second step, screen PIN unlock,
 * and trusted-place restriction state.
 */
export class SignInController {
  private readonly store: StateStore<SignInState, SignInAction>;
  private readonly options: SignInFlowOptions;

  constructor(options: SignInFlowOptions) {
    this.options = options;
    this.store = new StateStore(createInitialSignInState(), signInReducer);
  }

  get subscribe(): (listener: () => void) => () => void {
    return this.store.subscribe;
  }

  get getSnapshot(): () => SignInState {
    return this.store.getSnapshot;
  }

  selectWay(way: FirstStep): void {
    this.store.dispatch({ type: "select_way", way });
  }

  setRememberDevice(remember: boolean): void {
    this.store.dispatch({ type: "set_remember_device", remember });
  }

  clearError(): void {
    this.store.dispatch({ type: "clear_error" });
  }

  backToIdentify(): void {
    this.store.dispatch({ type: "back_to_identify" });
  }

  enterScreenLocked(error: AuthFlowError | null = null): void {
    this.store.dispatch({ type: "screen_locked", error });
  }

  async loadMethods(): Promise<SignInMethodsResponse | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const methods = await this.options.client.getSignInMethods();
      this.store.dispatch({ type: "methods_loaded", methods });
      return methods;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async submitPassword(
    identifier: string,
    password: string,
    extra?: { readonly issueIdToken?: boolean; readonly nonce?: string },
  ): Promise<AuthStepOutcome | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const req = {
        tenant_id: this.options.tenantId,
        identifier,
        password,
        client: this.options.clientKind ?? "browser",
        ...(this.options.clientId !== undefined ? { client_id: this.options.clientId } : {}),
        ...(extra?.issueIdToken !== undefined ? { issue_id_token: extra.issueIdToken } : {}),
        ...(extra?.nonce !== undefined ? { nonce: extra.nonce } : {}),
      };
      const outcome = await this.options.client.loginWithPassword(req);
      this.applyOutcome(outcome);
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  private resolveLanguage(explicit?: string): string | undefined {
    return explicit ?? this.options.getDefaultLanguage?.() ?? this.options.defaultLanguage;
  }

  async startEmailCode(email: string, language?: string): Promise<ActiveCodeChallenge | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const lang = this.resolveLanguage(language);
      const res = await this.options.client.startEmailOtp({
        tenant_id: this.options.tenantId,
        email,
        purpose: "sign_in",
        ...(lang !== undefined ? { language: lang } : {}),
      });
      const challenge: ActiveCodeChallenge = {
        challengeId: res.challenge_id,
        expiresInSecs: res.expires_in_secs,
        via: "email_code",
      };
      this.store.dispatch({ type: "code_started", challenge });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startOwnName(
    way: string,
    name: string,
    language?: string,
  ): Promise<ActiveCodeChallenge | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const lang = this.resolveLanguage(language);
      const res = await this.options.client.startOwnNameSignIn(way, {
        tenant_id: this.options.tenantId,
        name,
        ...(lang !== undefined ? { language: lang } : {}),
      });
      const challenge: ActiveCodeChallenge = {
        challengeId: res.challenge_id,
        expiresInSecs: res.expires_in_secs,
        via: "own",
        way,
        ...(res.masked_email !== undefined ? { maskedEmail: res.masked_email } : {}),
      };
      this.store.dispatch({ type: "code_started", challenge });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startPhoneCode(phone: string, language?: string): Promise<ActiveCodeChallenge | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const lang = this.resolveLanguage(language);
      const res = await this.options.client.startPhoneCode({
        tenant_id: this.options.tenantId,
        phone,
        ...(lang !== undefined ? { language: lang } : {}),
      });
      const challenge: ActiveCodeChallenge = {
        challengeId: res.challenge_id,
        expiresInSecs: res.expires_in_secs,
        via: "phone_code",
      };
      this.store.dispatch({ type: "code_started", challenge });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async submitCode(code: string): Promise<AuthStepOutcome | null> {
    const active = this.store.getSnapshot().codeChallenge;
    if (active === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const clientKind = this.options.clientKind ?? "browser";
      const outcome =
        active.via === "phone_code"
          ? await this.options.client.verifyPhoneCodeSignIn({
              challenge_id: active.challengeId,
              code,
              client: clientKind,
              ...(this.options.clientId !== undefined ? { client_id: this.options.clientId } : {}),
            })
          : await this.options.client.loginWithCode({
              challenge_id: active.challengeId,
              code,
              client: clientKind,
              ...(this.options.clientId !== undefined ? { client_id: this.options.clientId } : {}),
            });
      this.applyOutcome(outcome);
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startPasskey(identifier: string): Promise<PasskeyAuthStartResponse | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const challenge = await this.options.client.startPasskeyAuth({
        tenant_id: this.options.tenantId,
        identifier,
        client: this.options.clientKind ?? "browser",
      });
      this.store.dispatch({ type: "passkey_started", challenge });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async finishPasskey(
    credential: Readonly<Record<string, unknown>>,
  ): Promise<AuthStepOutcome | null> {
    const active = this.store.getSnapshot().passkeyChallenge;
    if (active === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const outcome = await this.options.client.finishPasskeyAuth({
        challenge_id: active.challenge_id,
        credential,
      });
      this.applyOutcome(outcome);
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startOAuth(
    providerId: string,
    redirectUri: string,
    scopes: readonly string[],
    extra?: { readonly inviteToken?: string; readonly newPerson?: boolean },
  ): Promise<ActiveOAuthRedirect | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.startOAuth({
        tenant_id: this.options.tenantId,
        provider_id: providerId,
        redirect_uri: redirectUri,
        scopes,
        client: this.options.clientKind ?? "browser",
        ...(extra?.inviteToken !== undefined ? { invite_token: extra.inviteToken } : {}),
        ...(extra?.newPerson !== undefined ? { new_person: extra.newPerson } : {}),
      });
      const redirect: ActiveOAuthRedirect = {
        providerId,
        authorizationUrl: res.authorization_url,
        state: res.state,
      };
      this.store.dispatch({ type: "oauth_started", redirect });
      return redirect;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async completeOAuthCallback(
    code: string,
    state: string,
    redirectUri: string,
    inviteToken?: string,
  ): Promise<OAuthCallbackOutcome | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const outcome = await this.options.client.completeOAuthCallback({
        state,
        code,
        redirect_uri: redirectUri,
        ...(inviteToken !== undefined ? { invite_token: inviteToken } : {}),
      });
      if (outcome.kind !== "linked") {
        this.applyOutcome(outcome);
      } else {
        this.store.dispatch({ type: "set_busy", busy: false });
      }
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async authenticateTelegram(
    botId: string,
    miniAppInitData: string,
    extra?: { readonly useEd25519ThirdParty?: boolean; readonly inviteToken?: string },
  ): Promise<AuthStepOutcome | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const outcome = await this.options.client.authenticateTelegram({
        tenant_id: this.options.tenantId,
        bot_id: botId,
        mini_app_init_data: miniAppInitData,
        ...(extra?.useEd25519ThirdParty !== undefined
          ? { use_ed25519_third_party: extra.useEd25519ThirdParty }
          : {}),
        ...(extra?.inviteToken !== undefined ? { invite_token: extra.inviteToken } : {}),
      });
      this.applyOutcome(outcome);
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startSecondStepEmail(language?: string): Promise<MfaEmailStartResponse | null> {
    const challenge = this.store.getSnapshot().mfaChallenge;
    if (challenge === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const lang = this.resolveLanguage(language);
      const res = await this.options.client.startMfaEmail({
        mfa_challenge_id: challenge.mfa_challenge_id,
        ...(lang !== undefined ? { language: lang } : {}),
      });
      this.store.dispatch({ type: "mfa_email_started", challenge: res });
      return res;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async submitSecondStep(input: SecondStepSubmitInput): Promise<AuthStepOutcome | null> {
    const snap = this.store.getSnapshot();
    const challenge = snap.mfaChallenge;
    if (challenge === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const emailChallengeId = snap.mfaEmailChallenge?.email_challenge_id;
      const outcome = await this.options.client.completeMfa({
        mfa_challenge_id: challenge.mfa_challenge_id,
        ...(input.code !== undefined ? { code: input.code } : {}),
        ...(input.recoveryCode !== undefined ? { recovery_code: input.recoveryCode } : {}),
        ...(input.password !== undefined ? { password: input.password } : {}),
        ...(input.emailCode !== undefined ? { email_code: input.emailCode } : {}),
        ...(input.emailCode !== undefined && emailChallengeId !== undefined
          ? { email_challenge_id: emailChallengeId }
          : {}),
      });
      this.applyOutcome(outcome);
      return outcome;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async beginTotpEnrollment(): Promise<TotpEnrollResponse | null> {
    const enrollment = this.store.getSnapshot().mfaEnrollment;
    if (enrollment === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.enrollTotp({
        accessToken: enrollment.enrollment_token,
      });
      this.store.dispatch({ type: "totp_enrolled", enrollment: res });
      return res;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async confirmTotpEnrollment(code: string): Promise<LoginResponse | null> {
    const snap = this.store.getSnapshot();
    if (snap.mfaEnrollment === null || snap.totpEnrollment === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.confirmTotp(
        {
          enrollment_id: snap.totpEnrollment.enrollment_id,
          code,
        },
        { accessToken: snap.mfaEnrollment.enrollment_token },
      );
      if (res.session !== undefined) {
        this.store.dispatch({ type: "authenticated", session: res.session });
        this.options.onAuthenticated?.(res.session);
        return res.session;
      }
      this.store.dispatch({ type: "set_busy", busy: false });
      return null;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async beginPasskeyEnrollment(
    req: PasskeyRegisterStartRequest = {},
  ): Promise<PasskeyRegisterStartResponse | null> {
    const enrollment = this.store.getSnapshot().mfaEnrollment;
    if (enrollment === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.startPasskeyRegister(req, {
        accessToken: enrollment.enrollment_token,
      });
      this.store.dispatch({ type: "passkey_register_started", challenge: res });
      return res;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async finishPasskeyEnrollment(
    label: string,
    credential: Readonly<Record<string, unknown>>,
  ): Promise<LoginResponse | null> {
    const snap = this.store.getSnapshot();
    if (snap.mfaEnrollment === null || snap.passkeyRegistration === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.finishPasskeyRegister(
        {
          challenge_id: snap.passkeyRegistration.challenge_id,
          label,
          credential,
        },
        { accessToken: snap.mfaEnrollment.enrollment_token },
      );
      if (res.session !== undefined) {
        this.store.dispatch({ type: "authenticated", session: res.session });
        this.options.onAuthenticated?.(res.session);
        return res.session;
      }
      this.store.dispatch({ type: "set_busy", busy: false });
      return null;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async unlockScreen(pin: string): Promise<boolean> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      await this.options.client.unlockScreen({ pin });
      this.store.dispatch({ type: "screen_unlocked" });
      return true;
    } catch (err: unknown) {
      if (err instanceof AuthApiError && err.isSessionNotLocked()) {
        this.store.dispatch({ type: "screen_unlocked" });
        return true;
      }
      if (err instanceof AuthApiError && err.isScreenPinFailure()) {
        this.store.dispatch({ type: "screen_locked", error: err.toFlowError() });
      } else {
        this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      }
      return false;
    }
  }

  async loadTrustedPlaces(): Promise<TrustedPlacesResponse | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const trustedPlaces = await this.options.client.getTrustedPlaces();
      this.store.dispatch({ type: "trusted_places_loaded", trustedPlaces });
      return trustedPlaces;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  private applyOutcome(outcome: AuthStepOutcome): void {
    switch (outcome.kind) {
      case "authenticated":
        this.store.dispatch({ type: "authenticated", session: outcome.session });
        this.options.onAuthenticated?.(outcome.session);
        break;
      case "mfa_challenge":
        this.store.dispatch({ type: "mfa_challenge", challenge: outcome.challenge });
        break;
      case "mfa_enrollment_required":
        this.store.dispatch({
          type: "mfa_enrollment_required",
          enrollment: outcome.enrollment,
        });
        break;
    }
  }
}
