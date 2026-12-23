import { type ReactNode, useEffect, useMemo, useSyncExternalStore } from "react";
import type { AuthClient } from "../client.ts";
import { useAuthClient } from "../context.tsx";
import {
  DevicesAndMethodsController,
  type DevicesAndMethodsState,
} from "../machines/devicesAndMethods.ts";
import type {
  ContactResponse,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  RemovalResult,
  TotpEnrollResponse,
} from "../types.ts";
import { type AuthFlowUiOptions, type AuthFlowUiResult, useResolvedFlowUi } from "../ui.tsx";

export interface UseDevicesAndMethodsOptions extends AuthFlowUiOptions {
  readonly client?: AuthClient;
  /** Automatically fetch sessions, screen PIN, contacts, and methods on mount. Defaults to `true`. */
  readonly autoLoad?: boolean;
}

export interface DevicesAndMethodsActions {
  readonly load: () => Promise<boolean>;
  readonly clearError: () => void;
  readonly signOutSession: (sessionId: string) => Promise<boolean>;
  readonly signOutAllSessions: () => Promise<boolean>;
  readonly lockCurrentScreen: () => Promise<boolean>;
  readonly setScreenPin: (pin: string) => Promise<boolean>;
  readonly removeScreenPin: () => Promise<boolean>;
  readonly addEmailContact: (email: string) => Promise<ContactResponse | null>;
  readonly makeContactPrimary: (contactId: string) => Promise<boolean>;
  readonly removeContact: (contactId: string) => Promise<RemovalResult | null>;
  readonly cancelContactRemoval: (contactId: string) => Promise<boolean>;
  readonly removeExternalAccount: (accountId: string) => Promise<RemovalResult | null>;
  readonly cancelExternalAccountRemoval: (accountId: string) => Promise<boolean>;
  readonly removePasskey: (passkeyId: string) => Promise<RemovalResult | null>;
  readonly removeTotp: () => Promise<RemovalResult | null>;
  readonly startTotpEnrollment: () => Promise<TotpEnrollResponse | null>;
  readonly confirmTotpEnrollment: (code: string) => Promise<boolean>;
  readonly startPasskeyRegistration: (
    req?: PasskeyRegisterStartRequest,
  ) => Promise<PasskeyRegisterStartResponse | null>;
  readonly finishPasskeyRegistration: (
    label: string,
    credential: Readonly<Record<string, unknown>>,
  ) => Promise<boolean>;
}

export interface UseDevicesAndMethodsResult extends AuthFlowUiResult {
  readonly state: DevicesAndMethodsState;
  readonly actions: DevicesAndMethodsActions;
}

export function useDevicesAndMethods(
  options: UseDevicesAndMethodsOptions = {},
): UseDevicesAndMethodsResult {
  const client = useAuthClient(options.client);
  const ui = useResolvedFlowUi(options);

  const controller = useMemo(() => new DevicesAndMethodsController({ client }), [client]);

  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );

  const autoLoad = options.autoLoad ?? true;
  useEffect(() => {
    if (autoLoad) {
      void controller.load();
    }
  }, [controller, autoLoad]);

  const actions = useMemo<DevicesAndMethodsActions>(
    () => ({
      load: () => controller.load(),
      clearError: () => controller.clearError(),
      signOutSession: (sessionId) => controller.signOutSession(sessionId),
      signOutAllSessions: () => controller.signOutAllSessions(),
      lockCurrentScreen: () => controller.lockCurrentScreen(),
      setScreenPin: (pin) => controller.setScreenPin(pin),
      removeScreenPin: () => controller.removeScreenPin(),
      addEmailContact: (email) => controller.addEmailContact(email),
      makeContactPrimary: (contactId) => controller.makeContactPrimary(contactId),
      removeContact: (contactId) => controller.removeContact(contactId),
      cancelContactRemoval: (contactId) => controller.cancelContactRemoval(contactId),
      removeExternalAccount: (accountId) => controller.removeExternalAccount(accountId),
      cancelExternalAccountRemoval: (accountId) =>
        controller.cancelExternalAccountRemoval(accountId),
      removePasskey: (passkeyId) => controller.removePasskey(passkeyId),
      removeTotp: () => controller.removeTotp(),
      startTotpEnrollment: () => controller.startTotpEnrollment(),
      confirmTotpEnrollment: (code) => controller.confirmTotpEnrollment(code),
      startPasskeyRegistration: (req) => controller.startPasskeyRegistration(req),
      finishPasskeyRegistration: (label, credential) =>
        controller.finishPasskeyRegistration(label, credential),
    }),
    [controller],
  );

  return { state, actions, ...ui };
}

export interface DevicesAndMethodsFlowProps extends UseDevicesAndMethodsOptions {
  readonly children: (flow: UseDevicesAndMethodsResult) => ReactNode;
}

/** Headless render-prop slot component for devices, PIN, contacts, and sign-in methods. */
export function DevicesAndMethodsFlow({
  children,
  ...options
}: DevicesAndMethodsFlowProps): ReactNode {
  const flow = useDevicesAndMethods(options);
  return children(flow);
}
