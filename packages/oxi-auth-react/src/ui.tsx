import { type ComponentType, createContext, type ReactNode, useContext, useMemo } from "react";
import { AuthApiError, type AuthErrorCode, type AuthFlowError } from "./errors.ts";
import {
  type AuthLocale,
  type AuthMessageDictionaries,
  type AuthMessages,
  assertValidAuthLocale,
  isAuthMessages,
  resolveErrorMessage,
  resolveLocaleDictionary,
  resolveOptionalLocaleDictionary,
} from "./i18n.ts";
import { builtInAuthMessages } from "./locales/builtIn.ts";

export interface AuthAlertSlotProps {
  readonly tone: "error" | "warning" | "info" | "success";
  readonly code?: AuthErrorCode;
  readonly message: string;
  readonly retryAfterSecs?: number;
  readonly attemptsLeft?: number;
}

export interface AuthButtonSlotProps {
  readonly type?: "button" | "submit" | "reset";
  readonly variant?: "primary" | "secondary" | "danger" | "ghost";
  readonly disabled?: boolean;
  readonly busy?: boolean;
  readonly onClick?: () => void;
  readonly children: ReactNode;
}

export interface AuthTextFieldSlotProps {
  readonly name: string;
  readonly label: string;
  readonly type?: "text" | "email" | "password" | "tel" | "one-time-code";
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly disabled?: boolean;
  readonly error?: string;
  readonly autoComplete?: string;
}

export interface AuthCheckboxSlotProps {
  readonly name: string;
  readonly label: string;
  readonly checked: boolean;
  readonly disabled?: boolean;
  readonly hint?: string;
  readonly onChange: (checked: boolean) => void;
}

export interface AuthSurfaceSlotProps {
  readonly title: string;
  readonly subtitle?: string;
  readonly children: ReactNode;
}

export interface AuthSpinnerSlotProps {
  readonly label: string;
}

export interface AuthLegalNoticeSlotProps {
  readonly text: string;
  readonly locale: AuthLocale;
}

/**
 * Optional design-system component slots injected by the consuming project so every auth
 * screen matches the host UI without modifying package code.
 */
export interface AuthUiComponents {
  readonly Alert: ComponentType<AuthAlertSlotProps>;
  readonly Button: ComponentType<AuthButtonSlotProps>;
  readonly TextField: ComponentType<AuthTextFieldSlotProps>;
  readonly Checkbox: ComponentType<AuthCheckboxSlotProps>;
  readonly Surface: ComponentType<AuthSurfaceSlotProps>;
  readonly Spinner: ComponentType<AuthSpinnerSlotProps>;
  readonly LegalNotice: ComponentType<AuthLegalNoticeSlotProps>;
}

export interface AuthUiConfig {
  /** Effective locale whose dictionary is currently active (after fallback resolution). */
  readonly locale: AuthLocale;
  /** Locale originally requested by the caller before fallback resolution. */
  readonly requestedLocale: AuthLocale;
  /** All locales available in the configured dictionary map (`1..N`). */
  readonly availableLocales: readonly AuthLocale[];
  readonly messages: AuthMessages;
  readonly components: Partial<AuthUiComponents>;
}

/**
 * Optional UI slot properties accepted by headless hooks and render-prop flow components.
 */
export interface AuthFlowUiOptions {
  readonly locale?: AuthLocale;
  readonly fallbackLocale?: AuthLocale;
  readonly messages?: AuthMessages | AuthMessageDictionaries;
  readonly components?: Partial<AuthUiComponents>;
}

/**
 * Resolved UI localization and design-system slots exposed alongside hook state and actions.
 */
export interface AuthFlowUiResult {
  readonly locale?: AuthLocale;
  readonly availableLocales?: readonly AuthLocale[];
  readonly messages?: AuthMessages;
  readonly components?: Partial<AuthUiComponents>;
  readonly formatError?: (error: AuthFlowError | AuthErrorCode) => string;
}

const AuthUiContext = createContext<AuthUiConfig | null>(null);

export interface AuthUiProviderProps {
  readonly locale: AuthLocale;
  /**
   * Optional fallback locale used when `locale` is missing from the dictionary map.
   * Defaults to the first available locale in the supplied map.
   */
  readonly fallbackLocale?: AuthLocale;
  /**
   * Either a single `AuthMessages` dictionary or a map of any `1..N` locales
   * (`Record<string, AuthMessages>`, for example `{ en }`, `{ ru, kk }`, or
   * `{ en, ru, kk, de }`). Defaults to `builtInAuthMessages` when neither `messages`
   * nor `dictionaries` is provided.
   */
  readonly messages?: AuthMessages | AuthMessageDictionaries;
  /** Alias for supplying a multi-locale dictionary map (`Record<string, AuthMessages>`). */
  readonly dictionaries?: AuthMessageDictionaries;
  /** Host design-system component slots. */
  readonly components?: Partial<AuthUiComponents>;
  readonly children: ReactNode;
}

function resolveMessagesInput(
  requestedLocale: AuthLocale,
  messages: AuthMessages | AuthMessageDictionaries | undefined,
  dictionaries: AuthMessageDictionaries | undefined,
  fallbackLocale: AuthLocale | undefined,
): {
  readonly locale: AuthLocale;
  readonly availableLocales: readonly AuthLocale[];
  readonly messages: AuthMessages;
} {
  assertValidAuthLocale(requestedLocale);
  if (fallbackLocale !== undefined) {
    assertValidAuthLocale(fallbackLocale);
  }
  if (messages !== undefined && isAuthMessages(messages)) {
    return {
      locale: requestedLocale,
      availableLocales: [requestedLocale],
      messages,
    };
  }
  const map = messages ?? dictionaries ?? builtInAuthMessages;
  const resolved = resolveLocaleDictionary(map, requestedLocale, fallbackLocale);
  return {
    locale: resolved.locale,
    availableLocales: resolved.availableLocales,
    messages: resolved.messages,
  };
}

/**
 * Provides localized message slots (for any `1..N` project languages) and host design-system
 * components to all headless hooks and render-prop flow components.
 */
export function AuthUiProvider({
  locale,
  fallbackLocale,
  messages,
  dictionaries,
  components,
  children,
}: AuthUiProviderProps): ReactNode {
  const resolved = useMemo(
    () => resolveMessagesInput(locale, messages, dictionaries, fallbackLocale),
    [locale, messages, dictionaries, fallbackLocale],
  );
  const value = useMemo<AuthUiConfig>(
    () => ({
      locale: resolved.locale,
      requestedLocale: locale,
      availableLocales: resolved.availableLocales,
      messages: resolved.messages,
      components: components ?? {},
    }),
    [resolved, locale, components],
  );
  return <AuthUiContext.Provider value={value}>{children}</AuthUiContext.Provider>;
}

/**
 * Read optional UI configuration from `AuthUiProvider` without throwing when absent.
 */
export function useOptionalAuthUi(): AuthUiConfig | null {
  return useContext(AuthUiContext);
}

/**
 * Resolve active locale, message dictionary, and component slots from explicit overrides
 * or `AuthUiProvider`. Throws a structured `invalid_config` error when no dictionary is provided.
 */
export function useAuthUi(explicit?: AuthFlowUiOptions): AuthUiConfig {
  const fromContext = useContext(AuthUiContext);
  const requestedLocale = explicit?.locale ?? fromContext?.locale;
  const explicitMessages = explicit?.messages;
  const fallbackLocale = explicit?.fallbackLocale;
  const contextComponents = fromContext?.components;
  const explicitComponents = explicit?.components;

  const resolved = useMemo<{
    readonly locale: AuthLocale;
    readonly requestedLocale: AuthLocale;
    readonly availableLocales: readonly AuthLocale[];
    readonly messages: AuthMessages;
  } | null>(() => {
    if (explicit?.locale !== undefined) {
      assertValidAuthLocale(explicit.locale);
    }
    if (fallbackLocale !== undefined) {
      assertValidAuthLocale(fallbackLocale);
    }
    if (explicitMessages !== undefined) {
      if (isAuthMessages(explicitMessages)) {
        if (requestedLocale === undefined) {
          return null;
        }
        assertValidAuthLocale(requestedLocale);
        return {
          locale: requestedLocale,
          requestedLocale,
          availableLocales: [requestedLocale],
          messages: explicitMessages,
        };
      }
      const fromMap = resolveOptionalLocaleDictionary(
        explicitMessages,
        requestedLocale,
        fallbackLocale,
      );
      return {
        locale: fromMap.locale,
        requestedLocale: requestedLocale ?? fromMap.locale,
        availableLocales: fromMap.availableLocales,
        messages: fromMap.messages,
      };
    }
    if (fromContext === null) {
      return null;
    }
    return {
      locale: explicit?.locale ?? fromContext.locale,
      requestedLocale: explicit?.locale ?? fromContext.requestedLocale,
      availableLocales: fromContext.availableLocales,
      messages: fromContext.messages,
    };
  }, [explicitMessages, requestedLocale, fallbackLocale, fromContext, explicit?.locale]);

  const value = useMemo<AuthUiConfig | null>(() => {
    if (resolved === null) {
      return null;
    }
    return {
      locale: resolved.locale,
      requestedLocale: resolved.requestedLocale,
      availableLocales: resolved.availableLocales,
      messages: resolved.messages,
      components:
        explicitComponents !== undefined
          ? { ...contextComponents, ...explicitComponents }
          : (contextComponents ?? {}),
    };
  }, [resolved, contextComponents, explicitComponents]);

  if (value === null) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return value;
}

export function useAuthLocale(explicit?: AuthLocale): AuthLocale {
  const fromContext = useContext(AuthUiContext);
  if (explicit !== undefined) {
    return assertValidAuthLocale(explicit);
  }
  const resolved = fromContext?.locale;
  if (resolved === undefined) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return assertValidAuthLocale(resolved);
}

export function useAuthMessages(explicit?: AuthMessages): AuthMessages {
  const fromContext = useContext(AuthUiContext);
  const resolved = explicit ?? fromContext?.messages;
  if (resolved === undefined) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return resolved;
}

export function useAuthComponents(explicit?: Partial<AuthUiComponents>): Partial<AuthUiComponents> {
  const fromContext = useContext(AuthUiContext);
  const contextComponents = fromContext?.components;
  return useMemo<Partial<AuthUiComponents>>(
    () =>
      explicit !== undefined ? { ...contextComponents, ...explicit } : (contextComponents ?? {}),
    [contextComponents, explicit],
  );
}

/**
 * Merge optional per-flow UI props with `AuthUiProvider` context without requiring a provider
 * for purely headless consumers.
 */
export function useResolvedFlowUi(explicit?: AuthFlowUiOptions): AuthFlowUiResult {
  const fromContext = useContext(AuthUiContext);
  const explicitLocale = explicit?.locale;
  const fallbackLocale = explicit?.fallbackLocale;
  const explicitMessages = explicit?.messages;
  const contextComponents = fromContext?.components;
  const explicitComponents = explicit?.components;

  return useMemo<AuthFlowUiResult>(() => {
    if (explicitLocale !== undefined) {
      assertValidAuthLocale(explicitLocale);
    }
    if (fallbackLocale !== undefined) {
      assertValidAuthLocale(fallbackLocale);
    }
    let locale: AuthLocale | undefined = explicitLocale ?? fromContext?.locale;
    let availableLocales: readonly AuthLocale[] | undefined = fromContext?.availableLocales;
    let messages: AuthMessages | undefined = fromContext?.messages;

    if (explicitMessages !== undefined) {
      if (isAuthMessages(explicitMessages)) {
        messages = explicitMessages;
        if (locale !== undefined) {
          assertValidAuthLocale(locale);
          availableLocales = [locale];
        }
      } else {
        const resolved = resolveOptionalLocaleDictionary(explicitMessages, locale, fallbackLocale);
        locale = resolved.locale;
        availableLocales = resolved.availableLocales;
        messages = resolved.messages;
      }
    }

    const out: {
      locale?: AuthLocale;
      availableLocales?: readonly AuthLocale[];
      messages?: AuthMessages;
      components?: Partial<AuthUiComponents>;
      formatError?: (error: AuthFlowError | AuthErrorCode) => string;
    } = {};
    if (locale !== undefined) {
      out.locale = locale;
    }
    if (availableLocales !== undefined) {
      out.availableLocales = availableLocales;
    }
    if (messages !== undefined) {
      const boundMessages = messages;
      out.messages = boundMessages;
      out.formatError = (error) => resolveErrorMessage(boundMessages, error);
    }
    if (explicitComponents !== undefined) {
      out.components = { ...contextComponents, ...explicitComponents };
    } else if (contextComponents !== undefined) {
      out.components = contextComponents;
    }
    return out;
  }, [
    explicitLocale,
    fallbackLocale,
    explicitMessages,
    fromContext,
    contextComponents,
    explicitComponents,
  ]);
}
