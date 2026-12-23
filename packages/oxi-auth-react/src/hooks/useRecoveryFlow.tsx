import { type ReactNode, useMemo, useRef, useSyncExternalStore } from "react";
import type { AuthClient } from "../client.ts";
import { useAuthClient } from "../context.tsx";
import { RecoveryController, type RecoveryState } from "../machines/recovery.ts";
import type { EmailOtpStartResponse, EmailOtpVerifyResponse } from "../types.ts";
import { type AuthFlowUiOptions, type AuthFlowUiResult, useResolvedFlowUi } from "../ui.tsx";

export interface UseRecoveryFlowOptions extends AuthFlowUiOptions {
  readonly client?: AuthClient;
  readonly tenantId: string;
  readonly defaultLanguage?: string;
}

export interface RecoveryFlowActions {
  readonly requestCode: (email: string, language?: string) => Promise<EmailOtpStartResponse | null>;
  readonly verifyCode: (code: string) => Promise<EmailOtpVerifyResponse | null>;
  readonly resumeWithChallenge: (challengeId: string, expiresInSecs?: number) => void;
  readonly setRemoveRecent: (removeRecent: boolean) => void;
  readonly submitNewPassword: (newPassword: string) => Promise<boolean>;
  readonly cancelContactRemoval: (contactId: string) => Promise<boolean>;
  readonly cancelExternalAccountRemoval: (accountId: string) => Promise<boolean>;
  readonly markAwaitingOrgConfirmation: () => void;
  readonly clearError: () => void;
  readonly reset: () => void;
}

export interface UseRecoveryFlowResult extends AuthFlowUiResult {
  readonly state: RecoveryState;
  readonly actions: RecoveryFlowActions;
}

export function useRecoveryFlow(options: UseRecoveryFlowOptions): UseRecoveryFlowResult {
  const client = useAuthClient(options.client);
  const ui = useResolvedFlowUi(options);
  const defaultLangRef = useRef<string | undefined>(options.defaultLanguage ?? ui.locale);
  defaultLangRef.current = options.defaultLanguage ?? ui.locale;

  const controller = useMemo(
    () =>
      new RecoveryController({
        client,
        tenantId: options.tenantId,
        getDefaultLanguage: () => defaultLangRef.current,
      }),
    [client, options.tenantId],
  );

  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );

  const actions = useMemo<RecoveryFlowActions>(
    () => ({
      requestCode: (email, language) => controller.requestCode(email, language),
      verifyCode: (code) => controller.verifyCode(code),
      resumeWithChallenge: (challengeId, expiresInSecs) =>
        controller.resumeWithChallenge(challengeId, expiresInSecs),
      setRemoveRecent: (removeRecent) => controller.setRemoveRecent(removeRecent),
      submitNewPassword: (newPassword) => controller.submitNewPassword(newPassword),
      cancelContactRemoval: (contactId) => controller.cancelContactRemoval(contactId),
      cancelExternalAccountRemoval: (accountId) =>
        controller.cancelExternalAccountRemoval(accountId),
      markAwaitingOrgConfirmation: () => controller.markAwaitingOrgConfirmation(),
      clearError: () => controller.clearError(),
      reset: () => controller.reset(),
    }),
    [controller],
  );

  return { state, actions, ...ui };
}

export interface RecoveryFlowProps extends UseRecoveryFlowOptions {
  readonly children: (flow: UseRecoveryFlowResult) => ReactNode;
}

/** Headless render-prop slot component for account recovery. */
export function RecoveryFlow({ children, ...options }: RecoveryFlowProps): ReactNode {
  const flow = useRecoveryFlow(options);
  return children(flow);
}
