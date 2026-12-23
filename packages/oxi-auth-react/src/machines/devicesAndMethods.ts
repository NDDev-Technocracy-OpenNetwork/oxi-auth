import type { AuthClient } from "../client.ts";
import { type AuthFlowError, toAuthFlowError } from "../errors.ts";
import type {
  AccountSignInMethodsResponse,
  ContactResponse,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  RemovalResult,
  ScreenPinResponse,
  SessionLine,
  TotpEnrollResponse,
} from "../types.ts";
import { StateStore } from "./store.ts";

export type DevicesActionKind =
  | "load"
  | "sign_out_session"
  | "sign_out_all"
  | "lock_screen"
  | "set_pin"
  | "remove_pin"
  | "add_contact"
  | "make_contact_primary"
  | "remove_contact"
  | "cancel_contact_removal"
  | "remove_external"
  | "cancel_external_removal"
  | "remove_passkey"
  | "remove_totp"
  | "enroll_totp"
  | "confirm_totp"
  | "register_passkey";

export type ScheduledRemovalItem =
  | { readonly kind: "contact"; readonly id: string; readonly leavesAt: string }
  | { readonly kind: "external_account"; readonly id: string; readonly leavesAt: string };

export interface LastRemovalOutcome {
  readonly kind: "contact" | "external_account" | "passkey" | "totp";
  readonly id?: string;
  readonly result: RemovalResult;
}

export interface DevicesAndMethodsState {
  readonly loading: boolean;
  readonly busyAction: DevicesActionKind | null;
  readonly error: AuthFlowError | null;
  readonly stepUpRequired: boolean;
  readonly sessionLocked: boolean;
  readonly sessions: readonly SessionLine[];
  readonly screenPin: ScreenPinResponse | null;
  readonly contacts: readonly ContactResponse[];
  readonly methods: AccountSignInMethodsResponse | null;
  readonly scheduledRemovals: readonly ScheduledRemovalItem[];
  readonly lastRemoval: LastRemovalOutcome | null;
  readonly totpEnrollment: TotpEnrollResponse | null;
  readonly passkeyRegistration: PasskeyRegisterStartResponse | null;
}

export type DevicesAndMethodsAction =
  | { readonly type: "start_action"; readonly action: DevicesActionKind }
  | { readonly type: "clear_error" }
  | {
      readonly type: "loaded";
      readonly sessions: readonly SessionLine[];
      readonly screenPin: ScreenPinResponse;
      readonly contacts: readonly ContactResponse[];
      readonly methods: AccountSignInMethodsResponse;
    }
  | { readonly type: "session_signed_out"; readonly sessionId: string }
  | { readonly type: "all_sessions_signed_out" }
  | { readonly type: "screen_locked_by_user" }
  | { readonly type: "pin_updated"; readonly isSet: boolean }
  | { readonly type: "contact_added"; readonly contact: ContactResponse }
  | { readonly type: "contact_made_primary"; readonly contactId: string }
  | {
      readonly type: "contact_removal_completed";
      readonly contactId: string;
      readonly result: RemovalResult;
    }
  | { readonly type: "contact_removal_cancelled"; readonly contactId: string }
  | {
      readonly type: "external_removal_completed";
      readonly accountId: string;
      readonly result: RemovalResult;
    }
  | { readonly type: "external_removal_cancelled"; readonly accountId: string }
  | {
      readonly type: "passkey_removal_completed";
      readonly passkeyId: string;
      readonly result: RemovalResult;
    }
  | { readonly type: "totp_removal_completed"; readonly result: RemovalResult }
  | { readonly type: "totp_enrolled"; readonly enrollment: TotpEnrollResponse }
  | { readonly type: "totp_confirmed" }
  | { readonly type: "passkey_register_started"; readonly challenge: PasskeyRegisterStartResponse }
  | { readonly type: "passkey_register_finished" }
  | { readonly type: "failed"; readonly error: AuthFlowError };

function deriveScheduledRemovals(
  contacts: readonly ContactResponse[],
  methods: AccountSignInMethodsResponse | null,
): readonly ScheduledRemovalItem[] {
  const items: ScheduledRemovalItem[] = [];
  for (const contact of contacts) {
    if (contact.leaves_at !== undefined) {
      items.push({ kind: "contact", id: contact.id, leavesAt: contact.leaves_at });
    }
  }
  if (methods !== null) {
    for (const ext of methods.external_accounts) {
      if (ext.leaves_at !== undefined) {
        items.push({ kind: "external_account", id: ext.id, leavesAt: ext.leaves_at });
      }
    }
  }
  return items;
}

export function createInitialDevicesAndMethodsState(): DevicesAndMethodsState {
  return {
    loading: false,
    busyAction: null,
    error: null,
    stepUpRequired: false,
    sessionLocked: false,
    sessions: [],
    screenPin: null,
    contacts: [],
    methods: null,
    scheduledRemovals: [],
    lastRemoval: null,
    totpEnrollment: null,
    passkeyRegistration: null,
  };
}

export function devicesAndMethodsReducer(
  state: DevicesAndMethodsState,
  action: DevicesAndMethodsAction,
): DevicesAndMethodsState {
  switch (action.type) {
    case "start_action":
      return {
        ...state,
        loading: action.action === "load" ? true : state.loading,
        busyAction: action.action,
        error: null,
        stepUpRequired: false,
      };
    case "clear_error":
      return { ...state, error: null, stepUpRequired: false };
    case "loaded":
      return {
        ...state,
        loading: false,
        busyAction: null,
        error: null,
        stepUpRequired: false,
        sessionLocked: false,
        sessions: action.sessions,
        screenPin: action.screenPin,
        contacts: action.contacts,
        methods: action.methods,
        scheduledRemovals: deriveScheduledRemovals(action.contacts, action.methods),
      };
    case "session_signed_out":
      return {
        ...state,
        busyAction: null,
        sessions: state.sessions.filter((s) => s.session_id !== action.sessionId),
      };
    case "all_sessions_signed_out":
      return {
        ...state,
        busyAction: null,
        sessions: [],
      };
    case "screen_locked_by_user":
      return {
        ...state,
        busyAction: null,
        sessionLocked: true,
        sessions: state.sessions.map((s) => (s.is_current ? { ...s, is_locked: true } : s)),
      };
    case "pin_updated":
      return {
        ...state,
        busyAction: null,
        screenPin:
          state.screenPin !== null
            ? { ...state.screenPin, is_set: action.isSet }
            : { is_set: action.isSet, digits: 6 },
      };
    case "contact_added": {
      const contacts = [...state.contacts, action.contact];
      return {
        ...state,
        busyAction: null,
        contacts,
        scheduledRemovals: deriveScheduledRemovals(contacts, state.methods),
      };
    }
    case "contact_made_primary": {
      const contacts = state.contacts.map((c) => ({
        ...c,
        primary: c.id === action.contactId,
      }));
      return { ...state, busyAction: null, contacts };
    }
    case "contact_removal_completed": {
      const { result } = action;
      const contacts =
        result.status === "removed"
          ? state.contacts.filter((c) => c.id !== action.contactId)
          : state.contacts.map((c) =>
              c.id === action.contactId ? { ...c, leaves_at: result.leavesAt } : c,
            );
      return {
        ...state,
        busyAction: null,
        contacts,
        scheduledRemovals: deriveScheduledRemovals(contacts, state.methods),
        lastRemoval: { kind: "contact", id: action.contactId, result },
      };
    }
    case "contact_removal_cancelled": {
      const contacts = state.contacts.map((c) => {
        if (c.id !== action.contactId) {
          return c;
        }
        const { leaves_at: _, ...rest } = c;
        return rest;
      });
      return {
        ...state,
        busyAction: null,
        contacts,
        scheduledRemovals: deriveScheduledRemovals(contacts, state.methods),
      };
    }
    case "external_removal_completed": {
      const { result } = action;
      const methods =
        state.methods === null
          ? null
          : {
              ...state.methods,
              external_accounts:
                result.status === "removed"
                  ? state.methods.external_accounts.filter((a) => a.id !== action.accountId)
                  : state.methods.external_accounts.map((a) =>
                      a.id === action.accountId ? { ...a, leaves_at: result.leavesAt } : a,
                    ),
            };
      return {
        ...state,
        busyAction: null,
        methods,
        scheduledRemovals: deriveScheduledRemovals(state.contacts, methods),
        lastRemoval: { kind: "external_account", id: action.accountId, result },
      };
    }
    case "external_removal_cancelled": {
      const methods =
        state.methods === null
          ? null
          : {
              ...state.methods,
              external_accounts: state.methods.external_accounts.map((a) => {
                if (a.id !== action.accountId) {
                  return a;
                }
                const { leaves_at: _, ...rest } = a;
                return rest;
              }),
            };
      return {
        ...state,
        busyAction: null,
        methods,
        scheduledRemovals: deriveScheduledRemovals(state.contacts, methods),
      };
    }
    case "passkey_removal_completed": {
      const methods =
        state.methods === null
          ? null
          : {
              ...state.methods,
              passkeys:
                action.result.status === "removed"
                  ? state.methods.passkeys.filter((p) => p.id !== action.passkeyId)
                  : state.methods.passkeys,
            };
      return {
        ...state,
        busyAction: null,
        methods,
        lastRemoval: { kind: "passkey", id: action.passkeyId, result: action.result },
      };
    }
    case "totp_removal_completed": {
      const methods =
        state.methods === null
          ? null
          : {
              ...state.methods,
              totp: action.result.status === "removed" ? null : state.methods.totp,
            };
      return {
        ...state,
        busyAction: null,
        methods,
        lastRemoval: { kind: "totp", result: action.result },
      };
    }
    case "totp_enrolled":
      return { ...state, busyAction: null, totpEnrollment: action.enrollment };
    case "totp_confirmed":
      return { ...state, busyAction: null, totpEnrollment: null };
    case "passkey_register_started":
      return { ...state, busyAction: null, passkeyRegistration: action.challenge };
    case "passkey_register_finished":
      return { ...state, busyAction: null, passkeyRegistration: null };
    case "failed":
      return {
        ...state,
        loading: false,
        busyAction: null,
        error: action.error,
        stepUpRequired: action.error.status === 403 && action.error.code === "step_up_required",
        sessionLocked:
          state.sessionLocked ||
          action.error.status === 423 ||
          action.error.code === "session_locked",
      };
  }
}

export interface DevicesAndMethodsOptions {
  readonly client: AuthClient;
}

/**
 * Headless state controller for "My devices and sign-in methods":
 * active sessions, sign out one/all, screen PIN management, contacts,
 * external accounts, passkeys, TOTP, 7-day grace (`leaves_at`), and cancel-removal.
 */
export class DevicesAndMethodsController {
  private readonly store: StateStore<DevicesAndMethodsState, DevicesAndMethodsAction>;
  private readonly client: AuthClient;

  constructor(options: DevicesAndMethodsOptions) {
    this.client = options.client;
    this.store = new StateStore(createInitialDevicesAndMethodsState(), devicesAndMethodsReducer);
  }

  get subscribe(): (listener: () => void) => () => void {
    return this.store.subscribe;
  }

  get getSnapshot(): () => DevicesAndMethodsState {
    return this.store.getSnapshot;
  }

  clearError(): void {
    this.store.dispatch({ type: "clear_error" });
  }

  async load(): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "load" });
    try {
      const [sessionsRes, screenPin, contacts, methods] = await Promise.all([
        this.client.listSessions(),
        this.client.getScreenPin(),
        this.client.listContacts(),
        this.client.listAccountSignInMethods(),
      ]);
      this.store.dispatch({
        type: "loaded",
        sessions: sessionsRes.sessions,
        screenPin,
        contacts,
        methods,
      });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async signOutSession(sessionId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "sign_out_session" });
    try {
      await this.client.logout({ session_id: sessionId });
      this.store.dispatch({ type: "session_signed_out", sessionId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async signOutAllSessions(): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "sign_out_all" });
    try {
      await this.client.logout({ revoke_all_sessions: true });
      this.store.dispatch({ type: "all_sessions_signed_out" });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async lockCurrentScreen(): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "lock_screen" });
    try {
      await this.client.lockScreen();
      this.store.dispatch({ type: "screen_locked_by_user" });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async setScreenPin(pin: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "set_pin" });
    try {
      await this.client.setScreenPin({ pin });
      this.store.dispatch({ type: "pin_updated", isSet: true });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async removeScreenPin(): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "remove_pin" });
    try {
      await this.client.removeScreenPin();
      this.store.dispatch({ type: "pin_updated", isSet: false });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async addEmailContact(email: string): Promise<ContactResponse | null> {
    this.store.dispatch({ type: "start_action", action: "add_contact" });
    try {
      const contact = await this.client.addEmailContact({ email });
      this.store.dispatch({ type: "contact_added", contact });
      return contact;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async makeContactPrimary(contactId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "make_contact_primary" });
    try {
      await this.client.makeContactPrimary(contactId);
      this.store.dispatch({ type: "contact_made_primary", contactId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async removeContact(contactId: string): Promise<RemovalResult | null> {
    this.store.dispatch({ type: "start_action", action: "remove_contact" });
    try {
      const result = await this.client.removeContact(contactId);
      this.store.dispatch({ type: "contact_removal_completed", contactId, result });
      return result;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async cancelContactRemoval(contactId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "cancel_contact_removal" });
    try {
      await this.client.cancelContactRemoval(contactId);
      this.store.dispatch({ type: "contact_removal_cancelled", contactId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async removeExternalAccount(accountId: string): Promise<RemovalResult | null> {
    this.store.dispatch({ type: "start_action", action: "remove_external" });
    try {
      const result = await this.client.removeExternalAccount(accountId);
      this.store.dispatch({ type: "external_removal_completed", accountId, result });
      return result;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async cancelExternalAccountRemoval(accountId: string): Promise<boolean> {
    this.store.dispatch({ type: "start_action", action: "cancel_external_removal" });
    try {
      await this.client.cancelExternalAccountRemoval(accountId);
      this.store.dispatch({ type: "external_removal_cancelled", accountId });
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async removePasskey(passkeyId: string): Promise<RemovalResult | null> {
    this.store.dispatch({ type: "start_action", action: "remove_passkey" });
    try {
      const result = await this.client.removePasskey(passkeyId);
      this.store.dispatch({ type: "passkey_removal_completed", passkeyId, result });
      return result;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async removeTotp(): Promise<RemovalResult | null> {
    this.store.dispatch({ type: "start_action", action: "remove_totp" });
    try {
      const result = await this.client.removeTotp();
      this.store.dispatch({ type: "totp_removal_completed", result });
      return result;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async startTotpEnrollment(): Promise<TotpEnrollResponse | null> {
    this.store.dispatch({ type: "start_action", action: "enroll_totp" });
    try {
      const enrollment = await this.client.enrollTotp();
      this.store.dispatch({ type: "totp_enrolled", enrollment });
      return enrollment;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async confirmTotpEnrollment(code: string): Promise<boolean> {
    const enrollment = this.store.getSnapshot().totpEnrollment;
    if (enrollment === null) {
      return false;
    }
    this.store.dispatch({ type: "start_action", action: "confirm_totp" });
    try {
      await this.client.confirmTotp({ enrollment_id: enrollment.enrollment_id, code });
      this.store.dispatch({ type: "totp_confirmed" });
      await this.load();
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }

  async startPasskeyRegistration(
    req: PasskeyRegisterStartRequest = {},
  ): Promise<PasskeyRegisterStartResponse | null> {
    this.store.dispatch({ type: "start_action", action: "register_passkey" });
    try {
      const challenge = await this.client.startPasskeyRegister(req);
      this.store.dispatch({ type: "passkey_register_started", challenge });
      return challenge;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return null;
    }
  }

  async finishPasskeyRegistration(
    label: string,
    credential: Readonly<Record<string, unknown>>,
  ): Promise<boolean> {
    const challenge = this.store.getSnapshot().passkeyRegistration;
    if (challenge === null) {
      return false;
    }
    this.store.dispatch({ type: "start_action", action: "register_passkey" });
    try {
      await this.client.finishPasskeyRegister({
        challenge_id: challenge.challenge_id,
        label,
        credential,
      });
      this.store.dispatch({ type: "passkey_register_finished" });
      await this.load();
      return true;
    } catch (err: unknown) {
      this.store.dispatch({ type: "failed", error: toAuthFlowError(err) });
      return false;
    }
  }
}
