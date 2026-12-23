import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { afterEach, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import {
  AUTH_BUILTIN_LOCALES,
  AUTH_KNOWN_ERROR_CODES,
  AUTH_SERVER_ERROR_CODES,
  AuthApiError,
  AuthClient,
  AuthClientProvider,
  type AuthLocale,
  type AuthMessageDictionaries,
  type AuthMessagesOverrides,
  type AuthUiComponents,
  AuthUiProvider,
  assertValidAuthMessages,
  builtInAuthMessages,
  DevicesAndMethodsFlow,
  defaultAuthMessages,
  extendMessages,
  isAuthLocale,
  isBuiltInAuthLocale,
  MembersAndInvitationsFlow,
  MODULE_PERMISSION_CODES,
  normalizeAuthLocale,
  RecoveryFlow,
  type RecoveryFlowActions,
  RoleBuilderFlow,
  resolveErrorMessage,
  resolveLocaleDictionary,
  resolvePermissionLabel,
  SignInFlow,
  type SignInFlowActions,
  useAuthLocale,
  useAuthUi,
  validateAuthMessages,
} from "../src/index.ts";
import {
  DE_AUTH_MESSAGES,
  EN_AUTH_MESSAGES,
  KK_AUTH_MESSAGES,
  LOCALE_EXAMPLES,
  RU_AUTH_MESSAGES,
  TR_AUTH_MESSAGES,
} from "./locales.ts";
import { type MockAuthServer, startMockAuthServer } from "./mockServer.ts";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const PACKAGE_SRC_DIR = join(THIS_DIR, "..", "src");
const REFUSALS_DOC_PATH = join(THIS_DIR, "..", "..", "..", "docs", "refusals.md");

let server: MockAuthServer | null = null;

afterEach(async () => {
  await server?.close();
  server = null;
});

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...walkFiles(full));
    } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
      out.push(full);
    }
  }
  return out.sort();
}

function collectLeafEntries(
  value: unknown,
  prefix = "",
  out: Map<string, string> = new Map(),
): Map<string, string> {
  if (typeof value === "string") {
    out.set(prefix, value);
    return out;
  }
  assert.ok(
    typeof value === "object" && value !== null && !Array.isArray(value),
    `Expected object or string leaf at "${prefix}"`,
  );
  for (const [k, v] of Object.entries(value)) {
    collectLeafEntries(v, prefix.length > 0 ? `${prefix}.${k}` : k, out);
  }
  return out;
}

const HOST_DESIGN_SYSTEM: AuthUiComponents = {
  Alert: ({ tone, code, message }) => (
    <div role="alert" data-slot="alert" data-tone={tone} data-code={code ?? ""}>
      {message}
    </div>
  ),
  Button: ({ variant, disabled, children }) => (
    <button
      type="button"
      data-slot="button"
      data-variant={variant ?? "primary"}
      disabled={disabled}
    >
      {children}
    </button>
  ),
  TextField: ({ name, label, value }) => (
    <label data-slot="text-field" data-name={name}>
      <span>{label}</span>
      <input name={name} defaultValue={value} />
    </label>
  ),
  Checkbox: ({ name, label, checked, disabled }) => (
    <label data-slot="checkbox" data-name={name}>
      <input type="checkbox" defaultChecked={checked} disabled={disabled} />
      <span>{label}</span>
    </label>
  ),
  Surface: ({ title, subtitle, children }) => (
    <section data-slot="surface">
      <h1>{title}</h1>
      {subtitle !== undefined ? <p>{subtitle}</p> : null}
      {children}
    </section>
  ),
  Spinner: ({ label }) => <div data-slot="spinner">{label}</div>,
  LegalNotice: ({ text, locale }) => (
    <aside data-slot="legal" lang={locale}>
      {text}
    </aside>
  ),
};

function MissingUiConsumer() {
  useAuthUi();
  return null;
}

function UiProbe() {
  const ui = useAuthUi();
  return (
    <div
      data-locale={ui.locale}
      data-requested={ui.requestedLocale}
      data-available={ui.availableLocales.join(",")}
    >
      {ui.messages.signIn.title}
    </div>
  );
}

function ExplicitLocaleProbe({ locale }: { readonly locale: AuthLocale }) {
  return <div data-explicit-locale={useAuthLocale(locale)} />;
}

function isInvalidConfigError(err: unknown): boolean {
  return err instanceof AuthApiError && err.code === "invalid_config" && err.status === 0;
}

describe("Localization (1..N languages), built-in ru/kk/en dictionaries, zero hardcoded copy, and UI slots", () => {
  test("contains zero hardcoded user-facing, technical, or legal prose in logic, hooks, controllers, client, and UI primitives", () => {
    const allowedMultiWordLiterals = new Set<string>(["Bearer "]);
    const files = walkFiles(PACKAGE_SRC_DIR).filter(
      (file) => !relative(PACKAGE_SRC_DIR, file).startsWith("locales/"),
    );
    assert.ok(files.length > 0);

    const checkText = (rel: string, kind: string, value: string): void => {
      assert.equal(
        /[^\x20-\x7E]/.test(value),
        false,
        `Non-ASCII ${kind} found in src/${rel}: "${value}"`,
      );
      if (/\s/.test(value)) {
        assert.ok(
          allowedMultiWordLiterals.has(value),
          `Unexpected multi-word ${kind} in src/${rel}: "${value}"`,
        );
      }
    };

    for (const file of files) {
      const rel = relative(PACKAGE_SRC_DIR, file);
      const raw = readFileSync(file, "utf8");
      const stripped = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*/g, "");

      const literalRe = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'/g;
      for (const match of stripped.matchAll(literalRe)) {
        checkText(rel, "string literal", match[1] ?? match[2] ?? "");
      }

      const templateRe = /`([^`\\]*(?:\\.[^`\\]*)*)`/g;
      for (const match of stripped.matchAll(templateRe)) {
        const staticOnly = (match[1] ?? "").replace(/\$\{[^}]*\}/g, "");
        checkText(rel, "template chunk", staticOnly);
      }

      if (file.endsWith(".tsx")) {
        const jsxTextRe = /<[A-Za-z][A-Za-z0-9_.]*(?:\s[^<>]*?)?>([^<{}>]+)<\//g;
        for (const match of stripped.matchAll(jsxTextRe)) {
          const text = (match[1] ?? "").trim();
          assert.equal(text.length, 0, `Hardcoded JSX text node found in src/${rel}: "${text}"`);
        }
      }
    }
  });

  test("covers 100% of docs/refusals.md HTTP error codes in AUTH_SERVER_ERROR_CODES", () => {
    const refusalsDoc = readFileSync(REFUSALS_DOC_PATH, "utf8");
    const [beforeAudit = "", afterAudit = ""] = refusalsDoc.split("## In the audit log");
    const nextSectionIdx = afterAudit.indexOf("\n## ");
    const httpTables = beforeAudit + (nextSectionIdx >= 0 ? afterAudit.slice(nextSectionIdx) : "");

    const docCodes = new Set<string>();
    for (const line of httpTables.split("\n")) {
      const row = /^\|\s*[0-9, ]+\s*\|\s*([^|]+)\|/.exec(line);
      if (row?.[1] === undefined) {
        continue;
      }
      for (const codeMatch of row[1].matchAll(/`([a-z0-9_]+)`/g)) {
        if (codeMatch[1] !== undefined) {
          docCodes.add(codeMatch[1]);
        }
      }
    }

    const packageCodes = new Set<string>(AUTH_SERVER_ERROR_CODES);
    const missing = [...docCodes].filter((code) => !packageCodes.has(code)).sort();
    assert.deepEqual(missing, [], `Missing docs/refusals.md codes: ${missing.join(", ")}`);

    for (const required of [
      "screen_pin_warning",
      "screen_pin_paused",
      "unknown_site",
      "existing_account",
      "session_not_locked",
      "invalid_name",
      "name_unknown",
      "rights_missing",
      "plan_outdated",
      "swap_or_strengthen_sign_in",
      "undo_expired",
      "erasure_replay_stopped",
    ]) {
      assert.ok(
        packageCodes.has(required),
        `Expected code "${required}" in AUTH_SERVER_ERROR_CODES`,
      );
    }
  });

  for (const [code, status, topic] of [
    ["address_proof_required", 403, LOCALE_EXAMPLES.codeTopic],
    ["challenge_required", 403, LOCALE_EXAMPLES.robotTopic],
    ["invalid_dpop_proof", 401, /DPoP/],
  ] as const) {
    test(`resolves localized ${code} messages in built-in and custom dictionaries`, () => {
      const dictionaries = { ...builtInAuthMessages, de: DE_AUTH_MESSAGES, tr: TR_AUTH_MESSAGES };
      const translations = new Set<string>();
      for (const [locale, dict] of Object.entries(dictionaries)) {
        const message = resolveErrorMessage(dict, { code, status });
        assert.notEqual(message, dict.errors.fallback, locale);
        assert.equal(message, dict.errors[code], locale);
        assert.match(message, topic, locale);
        assert.ok(!translations.has(message), `Duplicate translation for ${locale}`);
        translations.add(message);
      }
    });
  }

  test("validates completeness of built-in ru/kk/en dictionaries, extendMessages overrides, and missing-key detection", () => {
    assert.strictEqual(defaultAuthMessages, builtInAuthMessages);
    assert.deepEqual([...AUTH_BUILTIN_LOCALES], ["ru", "kk", "en"]);

    const ruLeaves = collectLeafEntries(RU_AUTH_MESSAGES);
    const kkLeaves = collectLeafEntries(KK_AUTH_MESSAGES);
    const enLeaves = collectLeafEntries(EN_AUTH_MESSAGES);
    assert.deepEqual([...ruLeaves.keys()].sort(), [...kkLeaves.keys()].sort());
    assert.deepEqual([...ruLeaves.keys()].sort(), [...enLeaves.keys()].sort());

    for (const locale of AUTH_BUILTIN_LOCALES) {
      const dict = builtInAuthMessages[locale];
      assert.deepEqual(validateAuthMessages(dict), []);
      assertValidAuthMessages(dict);
      for (const code of AUTH_KNOWN_ERROR_CODES) {
        assert.ok(resolveErrorMessage(dict, code).trim().length > 0);
      }
      assert.equal(resolveErrorMessage(dict, "future_unknown_code"), dict.errors.fallback);
      for (const perm of MODULE_PERMISSION_CODES) {
        assert.ok((resolvePermissionLabel(dict, perm) ?? "").trim().length > 0);
      }
    }

    assert.deepEqual(validateAuthMessages(DE_AUTH_MESSAGES), []);
    assert.deepEqual(validateAuthMessages(TR_AUTH_MESSAGES), []);

    // Verify genuine distinct translations across ru, kk, en, and custom de.
    for (const key of [
      "signIn.title",
      "ways.phone_code",
      "legal.termsNotice",
      "errors.screen_pin_warning",
      "errors.screen_pin_paused",
      "errors.unknown_site",
      "errors.existing_account",
      "errors.session_not_locked",
    ]) {
      const ru = ruLeaves.get(key);
      const kk = kkLeaves.get(key);
      const en = enLeaves.get(key);
      assert.notEqual(ru, en, `Expected ru !== en for ${key}`);
      assert.notEqual(kk, en, `Expected kk !== en for ${key}`);
      assert.notEqual(kk, ru, `Expected kk !== ru for ${key}`);
    }
    assert.ok(LOCALE_EXAMPLES.kazakhLetters.test([...kkLeaves.values()].join(" ")));

    // extendMessages deeply overrides selected keys without mutating the base dictionary.
    const customized = extendMessages(builtInAuthMessages.ru, {
      signIn: { title: LOCALE_EXAMPLES.signInTitle },
      legal: { termsNotice: LOCALE_EXAMPLES.notice },
      roles: { projectPermissions: { "books.publish": LOCALE_EXAMPLES.permission } },
      errors: { invalid_credentials: LOCALE_EXAMPLES.incorrectCredentials },
    });
    assert.equal(customized.signIn.title, LOCALE_EXAMPLES.signInTitle);
    assert.equal(customized.signIn.subtitle, RU_AUTH_MESSAGES.signIn.subtitle);
    assert.equal(customized.legal.termsNotice, LOCALE_EXAMPLES.notice);
    assert.equal(customized.errors.invalid_credentials, LOCALE_EXAMPLES.incorrectCredentials);
    assert.equal(customized.errors.not_found, RU_AUTH_MESSAGES.errors.not_found);
    assert.equal(RU_AUTH_MESSAGES.signIn.title, LOCALE_EXAMPLES.originalTitle);
    assert.equal(resolvePermissionLabel(customized, "books.publish"), LOCALE_EXAMPLES.permission);
    assert.equal(
      resolvePermissionLabel(customized, "auth.rights.ask"),
      RU_AUTH_MESSAGES.roles.modulePermissions["auth.rights.ask"],
    );
    assert.deepEqual(validateAuthMessages(customized), []);

    // validateAuthMessages detects blank or missing keys.
    const broken = extendMessages(EN_AUTH_MESSAGES, {
      signIn: { title: "   " },
      errors: { screen_pin_paused: "" },
    });
    assert.deepEqual(validateAuthMessages(broken), ["errors.screen_pin_paused", "signIn.title"]);
    assert.throws(() => assertValidAuthMessages(broken), /invalid_config/);

    assert.equal(isBuiltInAuthLocale("kk"), true);
    assert.equal(isBuiltInAuthLocale("de"), false);
    assert.equal(isAuthLocale("de"), true);
    assert.equal(isAuthLocale("zh-Hans-CN"), true);
    assert.equal(isAuthLocale("invalid locale!"), false);
    assert.equal(normalizeAuthLocale("kk-KZ"), "kk");
    assert.equal(normalizeAuthLocale("de-AT"), "de");
    assert.equal(normalizeAuthLocale("de-AT", ["en", "de"]), "de");
    assert.equal(normalizeAuthLocale("fr-FR", ["en", "ru"], "en"), "en");
    assert.equal(normalizeAuthLocale(null), undefined);
  });

  test("supports projects with 1 language ({ en }), 2 languages ({ ru, kk }), and 4+ languages including custom locales ({ en, ru, kk, de, tr })", () => {
    const client = new AuthClient({ baseUrl: "http://127.0.0.1:1" });

    // 1. Single-language project: { en }
    const oneLang: AuthMessageDictionaries = { en: EN_AUTH_MESSAGES };
    const oneHtml = renderToStaticMarkup(
      <AuthClientProvider client={client}>
        <AuthUiProvider locale="en" messages={oneLang} components={HOST_DESIGN_SYSTEM}>
          <UiProbe />
          <SignInFlow tenantId="t-1" autoLoadMethods={false}>
            {({ locale, availableLocales, messages }) => (
              <div data-one={locale} data-avail={availableLocales?.join(",")}>
                {messages?.signIn.title}
              </div>
            )}
          </SignInFlow>
        </AuthUiProvider>
      </AuthClientProvider>,
    );
    assert.ok(oneHtml.includes('data-locale="en"'));
    assert.ok(oneHtml.includes('data-available="en"'));
    assert.ok(oneHtml.includes(EN_AUTH_MESSAGES.signIn.title));

    // 2. Two-language project: { ru, kk }
    const twoLangs: AuthMessageDictionaries = {
      ru: RU_AUTH_MESSAGES,
      kk: KK_AUTH_MESSAGES,
    };
    for (const locale of ["ru", "kk"] as const) {
      const html = renderToStaticMarkup(
        <AuthClientProvider client={client}>
          <AuthUiProvider locale={locale} messages={twoLangs}>
            <UiProbe />
          </AuthUiProvider>
        </AuthClientProvider>,
      );
      assert.ok(html.includes(`data-locale="${locale}"`));
      assert.ok(html.includes('data-available="ru,kk"'));
      assert.ok(html.includes(twoLangs[locale]?.signIn.title ?? ""));
    }

    // 3. Five-language project including custom "de" and "tr": { en, ru, kk, de, tr }
    const fiveLangs: AuthMessageDictionaries = {
      en: EN_AUTH_MESSAGES,
      ru: RU_AUTH_MESSAGES,
      kk: KK_AUTH_MESSAGES,
      de: DE_AUTH_MESSAGES,
      tr: TR_AUTH_MESSAGES,
    };
    for (const [requested, expectedLocale, expectedDict] of [
      ["de", "de", DE_AUTH_MESSAGES],
      ["de-AT", "de", DE_AUTH_MESSAGES],
      ["tr", "tr", TR_AUTH_MESSAGES],
      ["kk", "kk", KK_AUTH_MESSAGES],
    ] as const) {
      const html = renderToStaticMarkup(
        <AuthClientProvider client={client}>
          <AuthUiProvider
            locale={requested}
            messages={fiveLangs}
            fallbackLocale="en"
            components={HOST_DESIGN_SYSTEM}
          >
            <UiProbe />
            <SignInFlow tenantId="t-1" autoLoadMethods={false}>
              {({ locale, messages, components, formatError }) => {
                assert.equal(locale, expectedLocale);
                assert.ok(messages !== undefined);
                assert.ok(components?.Surface !== undefined);
                assert.ok(components.Alert !== undefined);
                assert.ok(components.LegalNotice !== undefined);
                assert.ok(formatError !== undefined);
                const Surface = components.Surface;
                const Alert = components.Alert;
                const LegalNotice = components.LegalNotice;
                return (
                  <Surface title={messages.signIn.title} subtitle={messages.signIn.subtitle}>
                    <Alert
                      tone="warning"
                      code="screen_pin_warning"
                      message={formatError({
                        code: "screen_pin_warning",
                        status: 401,
                        attemptsLeft: 2,
                      })}
                    />
                    <LegalNotice text={messages.legal.termsNotice} locale={locale} />
                  </Surface>
                );
              }}
            </SignInFlow>
            <RecoveryFlow tenantId="t-1">
              {({ messages }) => <div data-recovery-title={messages?.recovery.title} />}
            </RecoveryFlow>
            <DevicesAndMethodsFlow autoLoad={false}>
              {({ messages }) => <div data-devices-title={messages?.devices.title} />}
            </DevicesAndMethodsFlow>
            <MembersAndInvitationsFlow autoLoad={false}>
              {({ messages }) => <div data-members-title={messages?.members.title} />}
            </MembersAndInvitationsFlow>
            <RoleBuilderFlow autoLoad={false}>
              {({ messages }) => <div data-roles-title={messages?.roles.title} />}
            </RoleBuilderFlow>
          </AuthUiProvider>
        </AuthClientProvider>,
      );
      assert.ok(html.includes(`data-locale="${expectedLocale}"`));
      assert.ok(html.includes('data-available="en,ru,kk,de,tr"'));
      assert.ok(html.includes(expectedDict.signIn.title));
      assert.ok(html.includes(expectedDict.errors.screen_pin_warning));
      assert.ok(html.includes(expectedDict.legal.termsNotice));
      assert.ok(html.includes(expectedDict.recovery.title));
      assert.ok(html.includes(expectedDict.devices.title));
      assert.ok(html.includes(expectedDict.members.title));
      assert.ok(html.includes(expectedDict.roles.title));
    }
  });

  test("falls back gracefully on unknown locales using explicit fallbackLocale or first available dictionary", () => {
    const client = new AuthClient({ baseUrl: "http://127.0.0.1:1" });
    const twoLangs: AuthMessageDictionaries = {
      ru: RU_AUTH_MESSAGES,
      kk: KK_AUTH_MESSAGES,
    };

    // Unknown locale with explicit fallbackLocale="kk".
    const explicitFallback = resolveLocaleDictionary(twoLangs, "fr", "kk");
    assert.equal(explicitFallback.locale, "kk");
    assert.equal(explicitFallback.fellBack, true);
    assert.deepEqual(explicitFallback.availableLocales, ["ru", "kk"]);

    const explicitFallbackHtml = renderToStaticMarkup(
      <AuthClientProvider client={client}>
        <AuthUiProvider locale="fr" fallbackLocale="kk" messages={twoLangs}>
          <UiProbe />
        </AuthUiProvider>
      </AuthClientProvider>,
    );
    assert.ok(explicitFallbackHtml.includes('data-locale="kk"'));
    assert.ok(explicitFallbackHtml.includes('data-requested="fr"'));
    assert.ok(explicitFallbackHtml.includes(KK_AUTH_MESSAGES.signIn.title));

    // Unknown locale without fallbackLocale defaults to the first entry ("ru").
    const defaultFirstHtml = renderToStaticMarkup(
      <AuthClientProvider client={client}>
        <AuthUiProvider locale="ja" messages={twoLangs}>
          <UiProbe />
        </AuthUiProvider>
      </AuthClientProvider>,
    );
    assert.ok(defaultFirstHtml.includes('data-locale="ru"'));
    assert.ok(defaultFirstHtml.includes('data-requested="ja"'));
    assert.ok(defaultFirstHtml.includes(RU_AUTH_MESSAGES.signIn.title));

    // Direct messages map prop on SignInFlow also supports arbitrary locales + fallbackLocale.
    const directMapHtml = renderToStaticMarkup(
      <AuthClientProvider client={client}>
        <SignInFlow
          tenantId="t-1"
          autoLoadMethods={false}
          locale="es"
          fallbackLocale="de"
          messages={{ en: EN_AUTH_MESSAGES, de: DE_AUTH_MESSAGES }}
        >
          {({ locale, messages, formatError }) => (
            <div data-direct-locale={locale}>
              {messages?.signIn.title}|{formatError?.("screen_pin_paused")}
            </div>
          )}
        </SignInFlow>
      </AuthClientProvider>,
    );
    assert.ok(directMapHtml.includes('data-direct-locale="de"'));
    assert.ok(directMapHtml.includes(DE_AUTH_MESSAGES.signIn.title));
    assert.ok(directMapHtml.includes(DE_AUTH_MESSAGES.errors.screen_pin_paused));

    // Empty dictionary map or missing provider throws structured invalid_config.
    assert.throws(
      () =>
        renderToStaticMarkup(
          <AuthUiProvider locale="en" messages={{}}>
            <UiProbe />
          </AuthUiProvider>,
        ),
      /invalid_config/,
    );
    assert.throws(() => renderToStaticMarkup(<MissingUiConsumer />), /invalid_config/);
  });

  test("propagates Accept-Language header and language payload for built-in and custom locales (ru, kk, en, de) in AuthClient and flow hooks", async () => {
    server = await startMockAuthServer({
      "GET /v1/auth/sign-in/methods": () => ({
        body: {
          ways: ["email_code", "phone_code", "password"],
          addresses: ["email", "phone"],
          remember_by_default: false,
          oauth_providers: [],
          telegram_bots: [],
        },
      }),
      "POST /v1/auth/email-otp/start": () => ({
        body: { challenge_id: "otp-lang", mfa_credit: false, expires_in_secs: 600 },
      }),
      "POST /v1/auth/mfa/email/start": () => ({
        body: { email_challenge_id: "mfa-lang", expires_in_secs: 300 },
      }),
      "POST /v1/auth/merges/confirmation": () => ({
        body: { challenge_id: "mconf-lang", expires_in_secs: 600 },
      }),
    });

    const testedLocales: readonly AuthLocale[] = ["ru", "kk", "en", "de"];
    let activeLocale: AuthLocale = "ru";
    const client = new AuthClient({
      baseUrl: server.baseUrl,
      getLocale: () => activeLocale,
    });

    for (const locale of testedLocales) {
      activeLocale = locale;
      assert.equal(client.getActiveLocale(), locale);

      server.clearRequests();
      await client.getSignInMethods();
      await client.startEmailOtp({
        tenant_id: "t-1",
        email: "alice@example.org",
        purpose: "sign_in",
      });
      await client.startMfaEmail({ mfa_challenge_id: "mfa-1" });
      await client.requestMergeConfirmation({
        kept: "p-1",
        gone: "p-2",
        record: "p-2",
        fingerprint: "fp-1",
      });

      assert.equal(server.requests.length, 4);
      for (const req of server.requests) {
        assert.equal(req.headers["accept-language"], locale);
      }
      assert.equal(
        (server.requests[1]?.body as { language?: string } | undefined)?.language,
        locale,
      );
      assert.equal(
        (server.requests[2]?.body as { language?: string } | undefined)?.language,
        locale,
      );
      assert.equal(
        (server.requests[3]?.body as { language?: string } | undefined)?.language,
        locale,
      );
    }

    // Explicit per-request locale or explicit body language overrides dynamic getLocale.
    server.clearRequests();
    activeLocale = "ru";
    await client.startEmailOtp(
      { tenant_id: "t-1", email: "alice@example.org", purpose: "sign_in" },
      { locale: "de" },
    );
    await client.startEmailOtp({
      tenant_id: "t-1",
      email: "alice@example.org",
      purpose: "sign_in",
      language: "kk",
    });
    assert.equal(server.requests[0]?.headers["accept-language"], "de");
    assert.equal((server.requests[0]?.body as { language?: string } | undefined)?.language, "de");
    assert.equal(server.requests[1]?.headers["accept-language"], "ru");
    assert.equal((server.requests[1]?.body as { language?: string } | undefined)?.language, "kk");

    // Hooks inside AuthUiProvider inherit the resolved locale (including custom "de" and fallbacks).
    const dictionaries: AuthMessageDictionaries = {
      ru: RU_AUTH_MESSAGES,
      kk: KK_AUTH_MESSAGES,
      en: EN_AUTH_MESSAGES,
      de: DE_AUTH_MESSAGES,
    };
    for (const locale of testedLocales) {
      server.clearRequests();
      const plainClient = new AuthClient({ baseUrl: server.baseUrl, locale });
      let signInActions: SignInFlowActions | undefined;
      let recoveryActions: RecoveryFlowActions | undefined;

      renderToStaticMarkup(
        <AuthClientProvider client={plainClient}>
          <AuthUiProvider locale={locale} messages={dictionaries}>
            <SignInFlow tenantId="t-1" autoLoadMethods={false}>
              {({ actions }) => {
                signInActions = actions;
                return null;
              }}
            </SignInFlow>
            <RecoveryFlow tenantId="t-1">
              {({ actions }) => {
                recoveryActions = actions;
                return null;
              }}
            </RecoveryFlow>
          </AuthUiProvider>
        </AuthClientProvider>,
      );

      await signInActions?.startEmailCode("alice@example.org");
      await recoveryActions?.requestCode("alice@example.org");
      assert.equal(server.requests.length, 2);
      assert.equal(server.requests[0]?.headers["accept-language"], locale);
      assert.equal(
        (server.requests[0]?.body as { language?: string } | undefined)?.language,
        locale,
      );
      assert.equal(server.requests[1]?.headers["accept-language"], locale);
      assert.equal(
        (server.requests[1]?.body as { language?: string } | undefined)?.language,
        locale,
      );
    }
  });

  test("blocks prototype pollution (__proto__, constructor, prototype) during extendMessages deep merge", () => {
    const malicious = JSON.parse(
      '{"__proto__":{"polluted":"top"},"constructor":{"prototype":{"pwned":"ctor"}},"prototype":{"pwned":"proto"},"signIn":{"title":"Safe Title","__proto__":{"nestedPolluted":"yes"},"constructor":"bad"},"roles":{"projectPermissions":{"__proto__":{"permPolluted":"yes"},"books.read":"Read books"}}}',
    ) as AuthMessagesOverrides;

    const merged = extendMessages(EN_AUTH_MESSAGES, malicious);
    assert.equal(Object.getPrototypeOf(merged), Object.prototype);
    assert.equal(Object.getPrototypeOf(merged.signIn), Object.prototype);
    assert.equal(Object.getPrototypeOf(merged.roles.projectPermissions), Object.prototype);
    assert.equal(Object.hasOwn(merged, "__proto__"), false);
    assert.equal(Object.hasOwn(merged, "constructor"), false);
    assert.equal(Object.hasOwn(merged, "prototype"), false);
    assert.equal(Object.hasOwn(merged.signIn, "__proto__"), false);
    assert.equal(Object.hasOwn(merged.signIn, "constructor"), false);
    assert.equal(Object.hasOwn(merged.roles.projectPermissions ?? {}, "__proto__"), false);
    assert.equal("polluted" in merged, false);
    assert.equal("polluted" in {}, false);
    assert.equal("pwned" in {}, false);
    assert.equal("nestedPolluted" in merged.signIn, false);
    assert.equal("permPolluted" in (merged.roles.projectPermissions ?? {}), false);
    assert.equal(merged.signIn.title, "Safe Title");
    assert.equal(merged.signIn.subtitle, EN_AUTH_MESSAGES.signIn.subtitle);
    assert.equal(resolvePermissionLabel(merged, "books.read"), "Read books");
    assert.deepEqual(validateAuthMessages(merged), []);
  });

  test("ignores Object.prototype keys in resolveErrorMessage and resolvePermissionLabel", () => {
    const customized = extendMessages(EN_AUTH_MESSAGES, {
      roles: { projectPermissions: { "books.read": "Read books" } },
    });

    for (const protoKey of ["toString", "constructor", "__proto__", "valueOf", "hasOwnProperty"]) {
      const fromCode = resolveErrorMessage(customized, protoKey);
      assert.equal(typeof fromCode, "string");
      assert.equal(fromCode, customized.errors.fallback);

      const fromFlowErr = resolveErrorMessage(customized, { code: protoKey, status: 400 });
      assert.equal(typeof fromFlowErr, "string");
      assert.equal(fromFlowErr, customized.errors.fallback);

      assert.equal(resolvePermissionLabel(EN_AUTH_MESSAGES, protoKey), undefined);
      assert.equal(resolvePermissionLabel(customized, protoKey), undefined);
    }
  });

  test("matches dictionaries and supported locales by longest BCP-47 subtag prefix", () => {
    const zhDicts: AuthMessageDictionaries = {
      "zh-Hans": EN_AUTH_MESSAGES,
      "zh-Hant": DE_AUTH_MESSAGES,
    };
    const zhResolved = resolveLocaleDictionary(zhDicts, "zh-Hant-TW");
    assert.equal(zhResolved.locale, "zh-Hant");
    assert.strictEqual(zhResolved.messages, DE_AUTH_MESSAGES);
    assert.equal(zhResolved.fellBack, false);

    const ptDicts: AuthMessageDictionaries = {
      "pt-BR": EN_AUTH_MESSAGES,
      "pt-PT": TR_AUTH_MESSAGES,
    };
    const ptResolved = resolveLocaleDictionary(ptDicts, "pt-PT-x");
    assert.equal(ptResolved.locale, "pt-PT");
    assert.strictEqual(ptResolved.messages, TR_AUTH_MESSAGES);
    assert.equal(ptResolved.fellBack, false);

    const zhRegionDicts: AuthMessageDictionaries = {
      "zh-Hans-CN": EN_AUTH_MESSAGES,
      "zh-Hant-TW": DE_AUTH_MESSAGES,
    };
    assert.equal(resolveLocaleDictionary(zhRegionDicts, "zh-Hant-HK").locale, "zh-Hant-TW");

    const enDicts: AuthMessageDictionaries = {
      "en-US": EN_AUTH_MESSAGES,
      en: DE_AUTH_MESSAGES,
    };
    assert.equal(resolveLocaleDictionary(enDicts, "en-GB").locale, "en");

    assert.equal(normalizeAuthLocale("zh-Hant-TW", ["zh-Hans", "zh-Hant"]), "zh-Hant");
    assert.equal(normalizeAuthLocale("pt-PT-x", ["pt-BR", "pt-PT"]), "pt-PT");
  });

  test("strictly validates BCP-47 locale tags in i18n helpers and UI components", () => {
    const badTags = [
      "",
      "e",
      "en-",
      "-en",
      "en--US",
      "en-US,en;q=0.9",
      " en",
      "en ",
      "en US",
      "en\r\nX-Injected: 1",
      "en\n",
      LOCALE_EXAMPLES.invalidTag,
      `en-${"a".repeat(33)}`,
    ];

    for (const bad of badTags) {
      assert.equal(isAuthLocale(bad), false, `expected isAuthLocale(${JSON.stringify(bad)}) false`);
      assert.throws(
        () => resolveLocaleDictionary({ en: EN_AUTH_MESSAGES }, bad),
        isInvalidConfigError,
      );
      assert.throws(
        () => resolveLocaleDictionary({ en: EN_AUTH_MESSAGES }, "fr", bad),
        isInvalidConfigError,
      );
      assert.throws(
        () => resolveLocaleDictionary({ [bad]: EN_AUTH_MESSAGES }, "en"),
        isInvalidConfigError,
      );
      assert.throws(
        () =>
          renderToStaticMarkup(
            <AuthUiProvider locale={bad} messages={EN_AUTH_MESSAGES}>
              <UiProbe />
            </AuthUiProvider>,
          ),
        isInvalidConfigError,
      );
      assert.throws(
        () =>
          renderToStaticMarkup(
            <AuthUiProvider locale="en" fallbackLocale={bad} messages={builtInAuthMessages}>
              <UiProbe />
            </AuthUiProvider>,
          ),
        isInvalidConfigError,
      );
      assert.throws(
        () => renderToStaticMarkup(<ExplicitLocaleProbe locale={bad} />),
        isInvalidConfigError,
      );
    }

    const client = new AuthClient({ baseUrl: "http://127.0.0.1:1" });
    assert.throws(
      () =>
        renderToStaticMarkup(
          <AuthClientProvider client={client}>
            <SignInFlow tenantId="t-1" autoLoadMethods={false} locale="en-US,en;q=0.9">
              {() => null}
            </SignInFlow>
          </AuthClientProvider>,
        ),
      isInvalidConfigError,
    );
  });

  test("preserves backwards-compatible 2-argument normalizeAuthLocale(value, fallback) alongside Iterable and 3-argument forms", () => {
    assert.equal(normalizeAuthLocale("ru-KZ", "en"), "ru");
    assert.equal(normalizeAuthLocale("kk-KZ", "ru"), "kk");
    assert.equal(normalizeAuthLocale("de-AT", "en"), "de");
    assert.equal(normalizeAuthLocale(null, "ru"), "ru");
    assert.equal(normalizeAuthLocale(undefined, "kk"), "kk");
    assert.equal(normalizeAuthLocale("", "en"), "en");
    assert.equal(normalizeAuthLocale("en-", "en"), "en");
    assert.equal(normalizeAuthLocale("en-US,en;q=0.9", "ru"), "ru");
    assert.equal(normalizeAuthLocale("en\r\n", "ru"), "ru");

    assert.equal(normalizeAuthLocale("de-AT", new Set(["en", "de"])), "de");
    assert.equal(normalizeAuthLocale("fr-FR", new Set(["en", "ru"]), "en"), "en");
    assert.equal(normalizeAuthLocale("fr-FR", new Set(["en", "ru"])), undefined);
  });
});
