import { type ReactNode, useEffect, useMemo, useRef, useSyncExternalStore } from "react";
import type { AuthClient } from "../client.ts";
import { useAuthClient } from "../context.tsx";
import type { AuthFlowError } from "../errors.ts";
import {
  type ActiveCodeChallenge,
  type ActiveOAuthRedirect,
  type SecondStepSubmitInput,
  SignInController,
  type SignInState,
} from "../machines/signIn.ts";
import type {
  AuthStepOutcome,
  ClientKind,
  FirstStep,
  LoginResponse,
  MfaEmailStartResponse,
  OAuthCallbackOutcome,
  PasskeyAuthStartResponse,
  PasskeyRegisterStartRequest,
  PasskeyRegisterStartResponse,
  SignInMethodsResponse,
  TotpEnrollResponse,
  TrustedPlacesResponse,
} from "../types.ts";
import { type AuthFlowUiOptions, type AuthFlowUiResult, useResolvedFlowUi } from "../ui.tsx";

export interface UseSignInFlowOptions extends AuthFlowUiOptions {
  readonly client?: AuthClient;
  readonly tenantId: string;
  readonly clientKind?: ClientKind;
  readonly clientId?: string;
  readonly defaultLanguage?: string;
  /** Automatically call `GET /v1/auth/sign-in/methods` on mount. Defaults to `true`. */
  readonly autoLoadMethods?: boolean;
  readonly onAuthenticated?: (session: LoginResponse) => void;
}

export interface SignInFlowActions {
  readonly loadMethods: () => Promise<SignInMethodsResponse | null>;
  readonly selectWay: (way: FirstStep) => void;
  readonly setRememberDevice: (remember: boolean) => void;
  readonly clearError: () => void;
  readonly backToIdentify: () => void;
  readonly enterScreenLocked: (error?: AuthFlowError | null) => void;
  readonly submitPassword: (
    identifier: string,
    password: string,
    extra?: { readonly issueIdToken?: boolean; readonly nonce?: string },
  ) => Promise<AuthStepOutcome | null>;
  readonly startEmailCode: (
    email: string,
    language?: string,
  ) => Promise<ActiveCodeChallenge | null>;
  readonly startOwnName: (
    way: string,
    name: string,
    language?: string,
  ) => Promise<ActiveCodeChallenge | null>;
  readonly startPhoneCode: (
    phone: string,
    language?: string,
  ) => Promise<ActiveCodeChallenge | null>;
  readonly submitCode: (code: string) => Promise<AuthStepOutcome | null>;
  readonly startPasskey: (identifier: string) => Promise<PasskeyAuthStartResponse | null>;
  readonly finishPasskey: (
    credential: Readonly<Record<string, unknown>>,
  ) => Promise<AuthStepOutcome | null>;
  readonly startOAuth: (
    providerId: string,
    redirectUri: string,
    scopes: readonly string[],
    extra?: { readonly inviteToken?: string; readonly newPerson?: boolean },
  ) => Promise<ActiveOAuthRedirect | null>;
  readonly completeOAuthCallback: (
    code: string,
    state: string,
    redirectUri: string,
    inviteToken?: string,
  ) => Promise<OAuthCallbackOutcome | null>;
  readonly authenticateTelegram: (
    botId: string,
    miniAppInitData: string,
    extra?: { readonly useEd25519ThirdParty?: boolean; readonly inviteToken?: string },
  ) => Promise<AuthStepOutcome | null>;
  readonly startSecondStepEmail: (language?: string) => Promise<MfaEmailStartResponse | null>;
  readonly submitSecondStep: (input: SecondStepSubmitInput) => Promise<AuthStepOutcome | null>;
  readonly beginTotpEnrollment: () => Promise<TotpEnrollResponse | null>;
  readonly confirmTotpEnrollment: (code: string) => Promise<LoginResponse | null>;
  readonly beginPasskeyEnrollment: (
    req?: PasskeyRegisterStartRequest,
  ) => Promise<PasskeyRegisterStartResponse | null>;
  readonly finishPasskeyEnrollment: (
    label: string,
    credential: Readonly<Record<string, unknown>>,
  ) => Promise<LoginResponse | null>;
  readonly unlockScreen: (pin: string) => Promise<boolean>;
  readonly loadTrustedPlaces: () => Promise<TrustedPlacesResponse | null>;
}

export interface UseSignInFlowResult extends AuthFlowUiResult {
  readonly state: SignInState;
  readonly actions: SignInFlowActions;
}

export function useSignInFlow(options: UseSignInFlowOptions): UseSignInFlowResult {
  const client = useAuthClient(options.client);
  const ui = useResolvedFlowUi(options);
  const onAuthRef = useRef(options.onAuthenticated);
  onAuthRef.current = options.onAuthenticated;
  const defaultLangRef = useRef<string | undefined>(options.defaultLanguage ?? ui.locale);
  defaultLangRef.current = options.defaultLanguage ?? ui.locale;

  const controller = useMemo(
    () =>
      new SignInController({
        client,
        tenantId: options.tenantId,
        ...(options.clientKind !== undefined ? { clientKind: options.clientKind } : {}),
        ...(options.clientId !== undefined ? { clientId: options.clientId } : {}),
        getDefaultLanguage: () => defaultLangRef.current,
        onAuthenticated: (session) => {
          onAuthRef.current?.(session);
        },
      }),
    [client, options.tenantId, options.clientKind, options.clientId],
  );

  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot,
  );

  const autoLoad = options.autoLoadMethods ?? true;
  useEffect(() => {
    if (autoLoad) {
      void controller.loadMethods();
    }
  }, [controller, autoLoad]);

  const actions = useMemo<SignInFlowActions>(
    () => ({
      loadMethods: () => controller.loadMethods(),
      selectWay: (way) => controller.selectWay(way),
      setRememberDevice: (remember) => controller.setRememberDevice(remember),
      clearError: () => controller.clearError(),
      backToIdentify: () => controller.backToIdentify(),
      enterScreenLocked: (error) => controller.enterScreenLocked(error),
      submitPassword: (identifier, password, extra) =>
        controller.submitPassword(identifier, password, extra),
      startEmailCode: (email, language) => controller.startEmailCode(email, language),
      startOwnName: (way, name, language) => controller.startOwnName(way, name, language),
      startPhoneCode: (phone, language) => controller.startPhoneCode(phone, language),
      submitCode: (code) => controller.submitCode(code),
      startPasskey: (identifier) => controller.startPasskey(identifier),
      finishPasskey: (credential) => controller.finishPasskey(credential),
      startOAuth: (providerId, redirectUri, scopes, extra) =>
        controller.startOAuth(providerId, redirectUri, scopes, extra),
      completeOAuthCallback: (code, oauthState, redirectUri, inviteToken) =>
        controller.completeOAuthCallback(code, oauthState, redirectUri, inviteToken),
      authenticateTelegram: (botId, miniAppInitData, extra) =>
        controller.authenticateTelegram(botId, miniAppInitData, extra),
      startSecondStepEmail: (language) => controller.startSecondStepEmail(language),
      submitSecondStep: (input) => controller.submitSecondStep(input),
      beginTotpEnrollment: () => controller.beginTotpEnrollment(),
      confirmTotpEnrollment: (code) => controller.confirmTotpEnrollment(code),
      beginPasskeyEnrollment: (req) => controller.beginPasskeyEnrollment(req),
      finishPasskeyEnrollment: (label, credential) =>
        controller.finishPasskeyEnrollment(label, credential),
      unlockScreen: (pin) => controller.unlockScreen(pin),
      loadTrustedPlaces: () => controller.loadTrustedPlaces(),
    }),
    [controller],
  );

  return { state, actions, ...ui };
}

export interface SignInFlowProps extends UseSignInFlowOptions {
  readonly children: (flow: UseSignInFlowResult) => ReactNode;
}

/** Headless render-prop slot component for the sign-in flow. */
export function SignInFlow({ children, ...options }: SignInFlowProps): ReactNode {
  const flow = useSignInFlow(options);
  return children(flow);
}
