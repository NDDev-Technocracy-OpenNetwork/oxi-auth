import type { AuthClient } from "../client.ts";
import { AuthApiError, type AuthFlowError, toAuthFlowError } from "../errors.ts";
import type { EmailOtpStartResponse, EmailOtpVerifyResponse, RecentAddition } from "../types.ts";
import { StateStore } from "./store.ts";

export type RecoveryPhase =
  "request" | "verify_code" | "set_password" | "awaiting_org_confirmation" | "completed";

export interface RecoveryState {
  readonly phase: RecoveryPhase;
  readonly busy: boolean;
  readonly error: AuthFlowError | null;
  readonly challengeId: string | null;
  readonly expiresInSecs: number | null;
  readonly recoveryToken: string | null;
  readonly recentAdditions: readonly RecentAddition[];
  readonly removeRecent: boolean;
  readonly removedRecent: boolean;
  readonly cancelledRemovalIds: readonly string[];
}

export type RecoveryAction =
  | { readonly type: "set_busy"; readonly busy: boolean }
  | { readonly type: "clear_error" }
  | {
      readonly type: "code_requested";
      readonly challengeId: string;
      readonly expiresInSecs: number;
    }
  | {
      readonly type: "code_verified";
      readonly recoveryToken: string;
      readonly recentAdditions: readonly RecentAddition[];
    }
  | { readonly type: "set_remove_recent"; readonly removeRecent: boolean }
  | { readonly type: "password_reset_completed"; readonly removedRecent: boolean }
  | { readonly type: "awaiting_org_confirmation"; readonly error: AuthFlowError | null }
  | { readonly type: "removal_cancelled"; readonly id: string }
  | { readonly type: "failed"; readonly error: AuthFlowError }
  | { readonly type: "reset" };

export function createInitialRecoveryState(): RecoveryState {
  return {
    phase: "request",
    busy: false,
    error: null,
    challengeId: null,
    expiresInSecs: null,
    recoveryToken: null,
    recentAdditions: [],
    removeRecent: false,
    removedRecent: false,
    cancelledRemovalIds: [],
  };
}

export function recoveryReducer(state: RecoveryState, action: RecoveryAction): RecoveryState {
  switch (action.type) {
    case "set_busy":
      return { ...state, busy: action.busy, error: action.busy ? null : state.error };
    case "clear_error":
      return { ...state, error: null };
    case "code_requested":
      return {
        ...state,
        phase: "verify_code",
        busy: false,
        error: null,
        challengeId: action.challengeId,
        expiresInSecs: action.expiresInSecs,
      };
    case "code_verified":
      return {
        ...state,
        phase: "set_password",
        busy: false,
        error: null,
        recoveryToken: action.recoveryToken,
        recentAdditions: action.recentAdditions,
        removeRecent: false,
      };
    case "set_remove_recent":
      return { ...state, removeRecent: action.removeRecent };
    case "password_reset_completed":
      return {
        ...state,
        phase: "completed",
        busy: false,
        error: null,
        recoveryToken: null,
        removedRecent: action.removedRecent,
      };
    case "awaiting_org_confirmation":
      return {
        ...state,
        phase: "awaiting_org_confirmation",
        busy: false,
        error: action.error,
      };
    case "removal_cancelled":
      return {
        ...state,
        busy: false,
        error: null,
        cancelledRemovalIds: state.cancelledRemovalIds.includes(action.id)
          ? state.cancelledRemovalIds
          : [...state.cancelledRemovalIds, action.id],
      };
    case "failed":
      if (action.error.status === 403 && action.error.code === "recovery_pending") {
        return {
          ...state,
          phase: "awaiting_org_confirmation",
          busy: false,
          error: action.error,
        };
      }
      return {
        ...state,
        busy: false,
        error: action.error,
      };
    case "reset":
      return createInitialRecoveryState();
  }
}

export interface RecoveryFlowOptions {
  readonly client: AuthClient;
  readonly tenantId: string;
  readonly defaultLanguage?: string;
  /** Optional dynamic default language supplier (for example from live `AuthUiProvider` locale). */
  readonly getDefaultLanguage?: () => string | undefined;
}

/**
 * Headless state controller for account recovery:
 * code request, code verification (`recent_additions`), password reset with `remove_recent`,
 * 7-day removal cancellation (`cancel-removal`), and organization confirmation waiting state.
 */
export class RecoveryController {
  private readonly store: StateStore<RecoveryState, RecoveryAction>;
  private readonly options: RecoveryFlowOptions;

  constructor(options: RecoveryFlowOptions) {
    this.options = options;
    this.store = new StateStore(createInitialRecoveryState(), recoveryReducer);
  }

  get subscribe(): (listener: () => void) => () => void {
    return this.store.subscribe;
  }

  get getSnapshot(): () => RecoveryState {
    return this.store.getSnapshot;
  }

  setRemoveRecent(removeRecent: boolean): void {
    this.store.dispatch({ type: "set_remove_recent", removeRecent });
  }

  resumeWithChallenge(challengeId: string, expiresInSecs = 600): void {
    this.store.dispatch({ type: "code_requested", challengeId, expiresInSecs });
  }

  markAwaitingOrgConfirmation(): void {
    this.store.dispatch({ type: "awaiting_org_confirmation", error: null });
  }

  clearError(): void {
    this.store.dispatch({ type: "clear_error" });
  }

  reset(): void {
    this.store.dispatch({ type: "reset" });
  }

  async requestCode(email: string, language?: string): Promise<EmailOtpStartResponse | null> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const lang = language ?? this.options.getDefaultLanguage?.() ?? this.options.defaultLanguage;
      const res = await this.options.client.startEmailOtp({
        tenant_id: this.options.tenantId,
        email,
        purpose: "account_recovery",
        ...(lang !== undefined ? { language: lang } : {}),
      });
      this.store.dispatch({
        type: "code_requested",
        challengeId: res.challenge_id,
        expiresInSecs: res.expires_in_secs,
      });
      return res;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async verifyCode(code: string): Promise<EmailOtpVerifyResponse | null> {
    const challengeId = this.store.getSnapshot().challengeId;
    if (challengeId === null) {
      return null;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      const res = await this.options.client.verifyEmailOtp({
        challenge_id: challengeId,
        purpose: "account_recovery",
        code,
      });
      if (res.recovery_token === undefined || res.recovery_token.length === 0) {
        this.store.dispatch({
          type: "failed",
          error: { code: "invalid_recovery_token", status: 400 },
        });
        return null;
      }
      this.store.dispatch({
        type: "code_verified",
        recoveryToken: res.recovery_token,
        recentAdditions: res.recent_additions ?? [],
      });
      return res;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async submitNewPassword(newPassword: string): Promise<boolean> {
    const snap = this.store.getSnapshot();
    if (snap.recoveryToken === null) {
      return false;
    }
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      await this.options.client.resetRecoveryPassword({
        recovery_token: snap.recoveryToken,
        new_password: newPassword,
        remove_recent: snap.removeRecent,
      });
      this.store.dispatch({
        type: "password_reset_completed",
        removedRecent: snap.removeRecent,
      });
      return true;
    } catch (err: unknown) {
      if (err instanceof AuthApiError && err.isRecoveryPending()) {
        this.store.dispatch({
          type: "awaiting_org_confirmation",
          error: err.toFlowError(),
        });
      } else {
        this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      }
      return false;
    }
  }

  async cancelContactRemoval(contactId: string): Promise<boolean> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      await this.options.client.cancelContactRemoval(contactId);
      this.store.dispatch({ type: "removal_cancelled", id: contactId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async cancelExternalAccountRemoval(accountId: string): Promise<boolean> {
    this.store.dispatch({ type: "set_busy", busy: true });
    try {
      await this.options.client.cancelExternalAccountRemoval(accountId);
      this.store.dispatch({ type: "removal_cancelled", id: accountId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }
}
