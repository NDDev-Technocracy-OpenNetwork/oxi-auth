import {
  AUTH_KNOWN_ERROR_CODES,
  AuthApiError,
  type AuthErrorCode,
  type AuthFlowError,
  type AuthKnownErrorCode,
} from "./errors.ts";
import {
  MODULE_PERMISSION_CODES,
  type ModulePermissionCode,
  type PermissionDisabledReason,
} from "./machines/roleBuilder.ts";
import type {
  ConfirmationRule,
  ErasureJurisdiction,
  FirstStep,
  KnownErasureStage,
  MemberStatusFilter,
  MergeConfirmFrom,
  MfaEnrollmentMethod,
  PermissionPerformer,
  PermissionScope,
  SecondStepMethod,
} from "./types.ts";

/**
 * Built-in dictionary language codes shipped ready-to-use by the package.
 * Consuming projects are not limited to these locales: any `1..N` language codes
 * (for example `"en"`, `["ru", "kk"]`, or `["en", "ru", "kk", "de", "tr", "zh"]`) are supported.
 */
export const AUTH_BUILTIN_LOCALES = ["ru", "kk", "en"] as const;

export type AuthBuiltInLocale = (typeof AUTH_BUILTIN_LOCALES)[number];

/** Backwards-compatible alias for the built-in locale list. */
export const AUTH_LOCALES = AUTH_BUILTIN_LOCALES;

/**
 * Any BCP-47 or custom project language tag, with autocomplete for built-in `"ru"`, `"kk"`, `"en"`.
 */
export type AuthLocale = AuthBuiltInLocale | (string & {});

const LANGUAGE_TAG_RE = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;
const FORBIDDEN_RECORD_KEYS = new Set<string>(["__proto__", "constructor", "prototype"]);

export function isBuiltInAuthLocale(value: string): value is AuthBuiltInLocale {
  return value === "ru" || value === "kk" || value === "en";
}

/**
 * Validate a strict BCP-47 language tag matching the backend `Language` rule (`kk`, `ru`, `en`,
 * `de-AT`, `zh-Hant-TW`, etc.): ASCII subtags only, length 2..35, no leading/trailing whitespace
 * or control characters.
 */
export function isAuthLocale(value: string): value is AuthLocale {
  return value.length >= 2 && value.length <= 35 && LANGUAGE_TAG_RE.test(value);
}

/**
 * Assert that `value` is a valid strict BCP-47 language tag, throwing a structured
 * `AuthApiError("invalid_config")` when empty, malformed, non-ASCII, or containing whitespace/CRLF.
 */
export function assertValidAuthLocale(value: string): AuthLocale {
  if (!isAuthLocale(value)) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return value;
}

function findBestLocaleKey(candidates: readonly string[], target: string): string | undefined {
  if (!isAuthLocale(target)) {
    return undefined;
  }
  const lower = target.toLowerCase();
  for (const candidate of candidates) {
    if (candidate === target) {
      return candidate;
    }
  }
  for (const candidate of candidates) {
    if (candidate.toLowerCase() === lower) {
      return candidate;
    }
  }

  const targetParts = lower.split("-");
  // 1) Longest exact BCP-47 subtag prefix of target (e.g. "zh-Hant-TW" -> "zh-Hant", "pt-PT-x" -> "pt-PT").
  for (let len = targetParts.length - 1; len >= 1; len -= 1) {
    const prefix = targetParts.slice(0, len).join("-");
    for (const candidate of candidates) {
      if (candidate.toLowerCase() === prefix) {
        return candidate;
      }
    }
  }

  // 2) Longest shared leading subtag prefix (e.g. "zh-Hant-HK" -> "zh-Hant-TW" over "zh-Hans-CN").
  let bestCandidate: string | undefined;
  let bestShared = 0;
  let bestCandidateLen = Number.POSITIVE_INFINITY;
  for (const candidate of candidates) {
    if (!isAuthLocale(candidate)) {
      continue;
    }
    const candidateParts = candidate.toLowerCase().split("-");
    const maxShared = Math.min(targetParts.length, candidateParts.length);
    let shared = 0;
    while (shared < maxShared && targetParts[shared] === candidateParts[shared]) {
      shared += 1;
    }
    if (
      shared > bestShared ||
      (shared > 0 && shared === bestShared && candidateParts.length < bestCandidateLen)
    ) {
      bestShared = shared;
      bestCandidateLen = candidateParts.length;
      bestCandidate = candidate;
    }
  }
  return bestCandidate;
}

/**
 * Normalize a BCP-47 language tag (for example `"ru-KZ"`, `"kk-KZ"`, `"de-AT"`).
 *
 * Supports both the backwards-compatible 2-argument form `normalizeAuthLocale(value, fallback)`
 * and the candidate-matching form `normalizeAuthLocale(value, supportedLocales, fallback)` using
 * longest BCP-47 subtag prefix matching.
 */
export function normalizeAuthLocale(value: string | null | undefined): AuthLocale | undefined;
export function normalizeAuthLocale(
  value: string | null | undefined,
  fallback: AuthLocale,
): AuthLocale;
export function normalizeAuthLocale(
  value: string | null | undefined,
  supportedLocales: Iterable<string>,
  fallback: AuthLocale,
): AuthLocale;
export function normalizeAuthLocale(
  value: string | null | undefined,
  supportedLocales?: Iterable<string> | AuthLocale | undefined,
  fallback?: AuthLocale | undefined,
): AuthLocale | undefined;
export function normalizeAuthLocale(
  value: string | null | undefined,
  supportedLocalesOrFallback?: Iterable<string> | AuthLocale | undefined,
  fallbackArg?: AuthLocale | undefined,
): AuthLocale | undefined {
  let supportedLocales: readonly string[] | undefined;
  let fallback: AuthLocale | undefined;

  if (typeof supportedLocalesOrFallback === "string") {
    fallback = supportedLocalesOrFallback;
  } else {
    supportedLocales =
      supportedLocalesOrFallback !== undefined ? Array.from(supportedLocalesOrFallback) : undefined;
    fallback = fallbackArg;
  }

  if (value === undefined || value === null || !isAuthLocale(value)) {
    return fallback;
  }

  if (supportedLocales !== undefined) {
    return findBestLocaleKey(supportedLocales, value) ?? fallback;
  }

  const lower = value.toLowerCase();
  return lower.split("-")[0] ?? lower;
}

export type AuthErrorMessages = {
  readonly [K in AuthKnownErrorCode]: string;
} & {
  /** Shown when a newer server release returns a refusal code unknown to this build. */
  readonly fallback: string;
};

export interface AuthCommonMessages {
  readonly submit: string;
  readonly cancel: string;
  readonly back: string;
  readonly retry: string;
  readonly save: string;
  readonly remove: string;
  readonly close: string;
  readonly loading: string;
  readonly confirm: string;
  readonly copy: string;
  readonly retryAfterLabel: string;
  readonly attemptsLeftLabel: string;
}

export interface AuthSignInMessages {
  readonly title: string;
  readonly subtitle: string;
  readonly identifierLabel: string;
  readonly passwordLabel: string;
  readonly codeLabel: string;
  readonly rememberDeviceLabel: string;
  readonly passwordChangeAdvisedNotice: string;
  readonly secondStepTitle: string;
  readonly enrollmentRequiredTitle: string;
  readonly screenLockedTitle: string;
  readonly screenPinLabel: string;
  readonly screenPinWarningNotice: string;
  readonly screenPinPausedNotice: string;
  readonly unlockAction: string;
  readonly trustedPlaceBlockedTitle: string;
  readonly recoveryPendingTitle: string;
  readonly existingAccountPrompt: string;
}

export interface AuthRecoveryMessages {
  readonly title: string;
  readonly requestSubtitle: string;
  readonly emailLabel: string;
  readonly sendCodeAction: string;
  readonly codeLabel: string;
  readonly verifyCodeAction: string;
  readonly recentAdditionsTitle: string;
  readonly removeRecentLabel: string;
  readonly newPasswordLabel: string;
  readonly resetPasswordAction: string;
  readonly awaitingOrgConfirmationTitle: string;
  readonly completedTitle: string;
  readonly cancelRemovalAction: string;
}

export interface AuthDevicesMessages {
  readonly title: string;
  readonly sessionsSectionTitle: string;
  readonly currentSessionBadge: string;
  readonly lockedSessionBadge: string;
  readonly signOutSessionAction: string;
  readonly signOutAllAction: string;
  readonly lockScreenAction: string;
  readonly screenPinSectionTitle: string;
  readonly setPinAction: string;
  readonly removePinAction: string;
  readonly contactsSectionTitle: string;
  readonly primaryContactBadge: string;
  readonly makePrimaryAction: string;
  readonly scheduledRemovalNotice: string;
  readonly cancelRemovalAction: string;
  readonly signInMethodsSectionTitle: string;
  readonly externalAccountsTitle: string;
  readonly passkeysTitle: string;
  readonly totpTitle: string;
}

export interface AuthMembersMessages {
  readonly title: string;
  readonly membersTabLabel: string;
  readonly invitationsTabLabel: string;
  readonly placeFilterLabel: string;
  readonly statusFilterLabel: string;
  readonly inviteAction: string;
  readonly onboardAction: string;
  readonly renewInvitationAction: string;
  readonly revokeInvitationAction: string;
  readonly suspendAction: string;
  readonly resumeAction: string;
  readonly endAction: string;
  readonly signOutMemberAction: string;
  readonly recoverContactAction: string;
  readonly confirmRecoveryAction: string;
  readonly loadMoreAction: string;
  readonly statuses: Readonly<Record<MemberStatusFilter, string>>;
}

export interface AuthRolesMessages {
  readonly title: string;
  readonly createRoleAction: string;
  readonly editRoleAction: string;
  readonly retireRoleAction: string;
  readonly roleNameLabel: string;
  readonly ownerRoleBadge: string;
  readonly impliedByLabel: string;
  readonly disabledReasons: Readonly<Record<PermissionDisabledReason, string>>;
  readonly scopes: Readonly<Record<PermissionScope, string>>;
  readonly confirmations: Readonly<Record<ConfirmationRule, string>>;
  readonly performers: Readonly<Record<PermissionPerformer, string>>;
  readonly modulePermissions: Readonly<Record<ModulePermissionCode, string>>;
  /** Optional host-defined domain permission labels keyed by permission code. */
  readonly projectPermissions?: Readonly<Record<string, string>>;
}

export interface AuthMergesMessages {
  readonly title: string;
  readonly planAction: string;
  readonly confirmAction: string;
  readonly executeAction: string;
  readonly historyTitle: string;
  readonly planSeparationAction: string;
  readonly executeSeparationAction: string;
  readonly confirmationNeeded: Readonly<Record<MergeConfirmFrom, string>>;
  readonly fingerprintLabel: string;
  readonly narrowedPermissionsNotice: string;
  readonly stayedRowsNotice: string;
}

export interface AuthLegalMessages {
  readonly termsNotice: string;
  readonly privacyNotice: string;
  readonly consentRequiredNotice: string;
  readonly erasureNotice: string;
  readonly erasureStages: Readonly<Record<KnownErasureStage, string>>;
  readonly jurisdictions: Readonly<Record<ErasureJurisdiction, string>>;
}

/**
 * Complete typed message slot contract supplied by the host project for each configured locale.
 */
export interface AuthMessages {
  readonly common: AuthCommonMessages;
  readonly ways: Readonly<Record<FirstStep, string>>;
  readonly secondSteps: Readonly<Record<SecondStepMethod, string>>;
  readonly mfaEnrollment: Readonly<Record<MfaEnrollmentMethod, string>>;
  readonly signIn: AuthSignInMessages;
  readonly recovery: AuthRecoveryMessages;
  readonly devices: AuthDevicesMessages;
  readonly members: AuthMembersMessages;
  readonly roles: AuthRolesMessages;
  readonly merges: AuthMergesMessages;
  readonly legal: AuthLegalMessages;
  readonly errors: AuthErrorMessages;
}

/**
 * Arbitrary dictionary map supporting any number of project languages (`1..N`).
 */
export type AuthMessageDictionaries = Readonly<Record<string, AuthMessages>>;

export type DeepPartial<T> = {
  readonly [K in keyof T]?: NonNullable<T[K]> extends object
    ? DeepPartial<NonNullable<T[K]>>
    : T[K];
};

export type AuthMessagesOverrides = DeepPartial<AuthMessages>;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function setOwnDataProperty(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function mergeRecords(
  base: Readonly<Record<string, unknown>>,
  overrides: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const safeBase: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const [key, baseValue] of Object.entries(base)) {
    if (FORBIDDEN_RECORD_KEYS.has(key)) {
      continue;
    }
    setOwnDataProperty(safeBase, key, baseValue);
  }
  for (const [key, overrideValue] of Object.entries(overrides)) {
    if (overrideValue === undefined || FORBIDDEN_RECORD_KEYS.has(key)) {
      continue;
    }
    const baseValue = Object.hasOwn(base, key) ? base[key] : undefined;
    if (isPlainRecord(baseValue) && isPlainRecord(overrideValue)) {
      setOwnDataProperty(safeBase, key, mergeRecords(baseValue, overrideValue));
    } else if (isPlainRecord(overrideValue)) {
      setOwnDataProperty(safeBase, key, mergeRecords({}, overrideValue));
    } else {
      setOwnDataProperty(safeBase, key, overrideValue);
    }
  }
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(safeBase)) {
    setOwnDataProperty(result, key, value);
  }
  return result;
}

/**
 * Create a new `AuthMessages` dictionary by deeply overriding selected phrases on top of a
 * complete base dictionary (for example `extendMessages(builtInAuthMessages.ru, { legal: ... })`).
 */
export function extendMessages(base: AuthMessages, overrides: AuthMessagesOverrides): AuthMessages {
  return mergeRecords(
    base as unknown as Record<string, unknown>,
    overrides as unknown as Record<string, unknown>,
  ) as unknown as AuthMessages;
}

/**
 * Distinguish a single `AuthMessages` dictionary from a locale-keyed `AuthMessageDictionaries` map.
 */
export function isAuthMessages(value: unknown): value is AuthMessages {
  if (!isPlainRecord(value)) {
    return false;
  }
  const common = value.common;
  const errors = value.errors;
  return (
    isPlainRecord(common) &&
    typeof common.submit === "string" &&
    isPlainRecord(errors) &&
    typeof errors.fallback === "string"
  );
}

export interface ResolvedLocaleDictionary {
  readonly locale: AuthLocale;
  readonly messages: AuthMessages;
  readonly availableLocales: readonly AuthLocale[];
  readonly fellBack: boolean;
}

function findDictionaryKey(
  dictionaries: AuthMessageDictionaries,
  keys: readonly string[],
  target: string,
): string | undefined {
  if (!isAuthLocale(target)) {
    return undefined;
  }
  if (Object.hasOwn(dictionaries, target)) {
    return target;
  }
  return findBestLocaleKey(keys, target);
}

/**
 * Resolve a dictionary for an optional `requestedLocale` from an arbitrary `1..N` map of locales,
 * validating every dictionary key and any supplied locale tags strictly as BCP-47 tags.
 */
export function resolveOptionalLocaleDictionary(
  dictionaries: AuthMessageDictionaries,
  requestedLocale: AuthLocale | undefined,
  fallbackLocale?: AuthLocale,
): ResolvedLocaleDictionary {
  const keys = Object.keys(dictionaries);
  const firstKey = keys[0];
  if (firstKey === undefined) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  for (const key of keys) {
    assertValidAuthLocale(key);
  }
  if (requestedLocale !== undefined) {
    assertValidAuthLocale(requestedLocale);
  }
  if (fallbackLocale !== undefined) {
    assertValidAuthLocale(fallbackLocale);
  }

  if (requestedLocale !== undefined) {
    const matched = findDictionaryKey(dictionaries, keys, requestedLocale);
    if (matched !== undefined && Object.hasOwn(dictionaries, matched)) {
      const dict = dictionaries[matched];
      if (dict !== undefined) {
        return {
          locale: matched,
          messages: dict,
          availableLocales: keys,
          fellBack: false,
        };
      }
    }
  }

  if (fallbackLocale !== undefined) {
    const matchedFallback = findDictionaryKey(dictionaries, keys, fallbackLocale);
    if (matchedFallback !== undefined && Object.hasOwn(dictionaries, matchedFallback)) {
      const dict = dictionaries[matchedFallback];
      if (dict !== undefined) {
        return {
          locale: matchedFallback,
          messages: dict,
          availableLocales: keys,
          fellBack: true,
        };
      }
    }
  }

  const firstDict = Object.hasOwn(dictionaries, firstKey) ? dictionaries[firstKey] : undefined;
  if (firstDict === undefined) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
  return {
    locale: firstKey,
    messages: firstDict,
    availableLocales: keys,
    fellBack: true,
  };
}

/**
 * Resolve a dictionary for `requestedLocale` from an arbitrary `1..N` map of locales:
 * 1) exact, case-insensitive, or longest BCP-47 subtag prefix match for `requestedLocale`;
 * 2) exact, case-insensitive, or longest BCP-47 subtag prefix match for `fallbackLocale` (when supplied);
 * 3) the first available dictionary in `dictionaries`.
 * Throws a structured `invalid_config` error when `dictionaries` is empty or any locale tag is invalid.
 */
export function resolveLocaleDictionary(
  dictionaries: AuthMessageDictionaries,
  requestedLocale: AuthLocale,
  fallbackLocale?: AuthLocale,
): ResolvedLocaleDictionary {
  assertValidAuthLocale(requestedLocale);
  return resolveOptionalLocaleDictionary(dictionaries, requestedLocale, fallbackLocale);
}

const REQUIRED_SECTION_KEYS: Readonly<Record<string, readonly string[]>> = {
  common: [
    "submit",
    "cancel",
    "back",
    "retry",
    "save",
    "remove",
    "close",
    "loading",
    "confirm",
    "copy",
    "retryAfterLabel",
    "attemptsLeftLabel",
  ],
  ways: ["email_code", "phone_code", "password", "passkey", "external", "own"],
  secondSteps: ["totp", "recovery_code", "email_code", "passkey", "pwd"],
  mfaEnrollment: ["password", "totp", "passkey"],
  signIn: [
    "title",
    "subtitle",
    "identifierLabel",
    "passwordLabel",
    "codeLabel",
    "rememberDeviceLabel",
    "passwordChangeAdvisedNotice",
    "secondStepTitle",
    "enrollmentRequiredTitle",
    "screenLockedTitle",
    "screenPinLabel",
    "screenPinWarningNotice",
    "screenPinPausedNotice",
    "unlockAction",
    "trustedPlaceBlockedTitle",
    "recoveryPendingTitle",
    "existingAccountPrompt",
  ],
  recovery: [
    "title",
    "requestSubtitle",
    "emailLabel",
    "sendCodeAction",
    "codeLabel",
    "verifyCodeAction",
    "recentAdditionsTitle",
    "removeRecentLabel",
    "newPasswordLabel",
    "resetPasswordAction",
    "awaitingOrgConfirmationTitle",
    "completedTitle",
    "cancelRemovalAction",
  ],
  devices: [
    "title",
    "sessionsSectionTitle",
    "currentSessionBadge",
    "lockedSessionBadge",
    "signOutSessionAction",
    "signOutAllAction",
    "lockScreenAction",
    "screenPinSectionTitle",
    "setPinAction",
    "removePinAction",
    "contactsSectionTitle",
    "primaryContactBadge",
    "makePrimaryAction",
    "scheduledRemovalNotice",
    "cancelRemovalAction",
    "signInMethodsSectionTitle",
    "externalAccountsTitle",
    "passkeysTitle",
    "totpTitle",
  ],
  members: [
    "title",
    "membersTabLabel",
    "invitationsTabLabel",
    "placeFilterLabel",
    "statusFilterLabel",
    "inviteAction",
    "onboardAction",
    "renewInvitationAction",
    "revokeInvitationAction",
    "suspendAction",
    "resumeAction",
    "endAction",
    "signOutMemberAction",
    "recoverContactAction",
    "confirmRecoveryAction",
    "loadMoreAction",
  ],
  "members.statuses": ["active", "suspended", "ended"],
  roles: [
    "title",
    "createRoleAction",
    "editRoleAction",
    "retireRoleAction",
    "roleNameLabel",
    "ownerRoleBadge",
    "impliedByLabel",
  ],
  "roles.disabledReasons": [
    "place_closed",
    "owner_role_locked",
    "caller_lacks_permission",
    "caller_lacks_implied_permission",
    "can_check_denied",
  ],
  "roles.scopes": ["place", "organization"],
  "roles.confirmations": ["not_needed", "person", "person_or_delegation"],
  "roles.performers": ["person", "service", "agent"],
  "roles.modulePermissions": MODULE_PERMISSION_CODES,
  merges: [
    "title",
    "planAction",
    "confirmAction",
    "executeAction",
    "historyTitle",
    "planSeparationAction",
    "executeSeparationAction",
    "fingerprintLabel",
    "narrowedPermissionsNotice",
    "stayedRowsNotice",
  ],
  "merges.confirmationNeeded": ["kept", "gone", "both"],
  legal: ["termsNotice", "privacyNotice", "consentRequiredNotice", "erasureNotice"],
  "legal.erasureStages": ["can_come_back", "being_erased", "erased", "came_back"],
  "legal.jurisdictions": ["gdpr_art17", "kz_law_94v_art18", "ru_fz152_art21"],
};

function readPath(root: unknown, path: string): unknown {
  let cursor: unknown = root;
  for (const segment of path.split(".")) {
    if (!isPlainRecord(cursor) || !Object.hasOwn(cursor, segment)) {
      return undefined;
    }
    cursor = cursor[segment];
  }
  return cursor;
}

/**
 * Validate that a message dictionary contains non-empty strings for every required UI key
 * and every known refusal code (plus `errors.fallback`). Returns missing or empty key paths.
 */
export function validateAuthMessages(
  messages: AuthMessages,
  requiredErrorCodes: readonly string[] = AUTH_KNOWN_ERROR_CODES,
): readonly string[] {
  const missing: string[] = [];

  for (const [sectionPath, keys] of Object.entries(REQUIRED_SECTION_KEYS)) {
    const section = readPath(messages, sectionPath);
    for (const key of keys) {
      const value =
        isPlainRecord(section) && Object.hasOwn(section, key) ? section[key] : undefined;
      if (typeof value !== "string" || value.trim().length === 0) {
        missing.push(`${sectionPath}.${key}`);
      }
    }
  }

  const errorsSection = readPath(messages, "errors");
  for (const code of [...requiredErrorCodes, "fallback"]) {
    const value =
      isPlainRecord(errorsSection) && Object.hasOwn(errorsSection, code)
        ? errorsSection[code]
        : undefined;
    if (typeof value !== "string" || value.trim().length === 0) {
      missing.push(`errors.${code}`);
    }
  }

  return missing.sort();
}

/**
 * Assert that a dictionary covers every required UI key and refusal code, throwing a
 * structured `invalid_config` error when incomplete.
 */
export function assertValidAuthMessages(
  messages: AuthMessages,
  requiredErrorCodes: readonly string[] = AUTH_KNOWN_ERROR_CODES,
): void {
  if (validateAuthMessages(messages, requiredErrorCodes).length > 0) {
    throw new AuthApiError({ code: "invalid_config", status: 0 });
  }
}

/**
 * Look up a localized refusal string for a structured `AuthFlowError` or error code,
 * falling back to `messages.errors.fallback` for unknown future codes.
 */
export function resolveErrorMessage(
  messages: AuthMessages,
  error: AuthFlowError | AuthErrorCode,
): string {
  const code = typeof error === "string" ? error : error.code;
  const table = messages.errors as Readonly<Record<string, unknown>>;
  if (Object.hasOwn(table, code)) {
    const value = table[code];
    if (typeof value === "string") {
      return value;
    }
  }
  return messages.errors.fallback;
}

/**
 * Look up a localized label for a project or built-in module permission code.
 */
export function resolvePermissionLabel(messages: AuthMessages, code: string): string | undefined {
  const projectTable = messages.roles.projectPermissions as
    | Readonly<Record<string, unknown>>
    | undefined;
  if (projectTable !== undefined && Object.hasOwn(projectTable, code)) {
    const fromProject = projectTable[code];
    if (typeof fromProject === "string") {
      return fromProject;
    }
  }
  const moduleTable = messages.roles.modulePermissions as Readonly<Record<string, unknown>>;
  if (Object.hasOwn(moduleTable, code)) {
    const fromModule = moduleTable[code];
    if (typeof fromModule === "string") {
      return fromModule;
    }
  }
  return undefined;
}
