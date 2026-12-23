import {
  type AuthMessageDictionaries,
  type AuthMessages,
  builtInAuthMessages,
  EN_AUTH_MESSAGES,
  extendMessages,
  KK_AUTH_MESSAGES,
  RU_AUTH_MESSAGES,
} from "../src/index.ts";

export { builtInAuthMessages, EN_AUTH_MESSAGES, KK_AUTH_MESSAGES, RU_AUTH_MESSAGES };

/**
 * Custom German dictionary demonstrating how a consuming project adds any custom language
 * beyond the built-in `ru`/`kk`/`en` set using `extendMessages`.
 */
export const DE_AUTH_MESSAGES: AuthMessages = extendMessages(EN_AUTH_MESSAGES, {
  common: {
    submit: "Weiter",
    cancel: "Abbrechen",
    back: "Zurück",
    retry: "Erneut versuchen",
    save: "Speichern",
    remove: "Entfernen",
    close: "Schließen",
    loading: "Wird geladen...",
    confirm: "Bestätigen",
    copy: "Kopieren",
    retryAfterLabel: "Erneut versuchen in (Sek.)",
    attemptsLeftLabel: "Verbleibende Versuche",
  },
  ways: {
    email_code: "E-Mail-Code",
    phone_code: "Telefon-Code",
    password: "E-Mail und Passwort",
    passkey: "Passkey",
    external: "Externer Anbieter",
    own: "Anmeldung mit Name",
  },
  signIn: {
    title: "Anmelden",
    subtitle: "Wählen Sie eine Anmeldemethode",
    screenLockedTitle: "Bildschirm gesperrt",
    screenPinWarningNotice: "Nur noch wenige PIN-Versuche übrig.",
    screenPinPausedNotice: "PIN-Eingabe vorübergehend pausiert.",
    unlockAction: "Entsperren",
  },
  recovery: {
    title: "Kontowiederherstellung",
  },
  devices: {
    title: "Geräte und Anmeldemethoden",
  },
  members: {
    title: "Mitglieder und Einladungen",
  },
  roles: {
    title: "Rollen und Berechtigungen",
  },
  merges: {
    title: "Konten zusammenführen",
  },
  legal: {
    termsNotice: "Mit der Fortsetzung akzeptieren Sie die Nutzungsbedingungen.",
    privacyNotice: "Personenbezogene Daten werden gemäß der Datenschutzrichtlinie verarbeitet.",
  },
  errors: {
    address_proof_required: "Geben Sie zur Anmeldung den Code aus der E-Mail ein.",
    challenge_required: "Bestätigen Sie, dass Sie kein Roboter sind, um fortzufahren.",
    invalid_credentials: "Ungültige Anmeldedaten.",
    invalid_dpop_proof: "Die DPoP-Prüfung für diese Anfrage ist fehlgeschlagen.",
    screen_pin_warning: "Falsche Bildschirm-PIN. Warnung: nur noch wenige Versuche.",
    screen_pin_paused: "Zu viele falsche PIN-Versuche. Bitte warten Sie vor dem nächsten Versuch.",
    unknown_site: "Unbekannte Website-Adresse für diesen Authentifizierungsserver.",
    existing_account: "Diese Adresse gehört bereits zu einem Konto. Bitte melden Sie sich an.",
    session_not_locked: "Der Bildschirm dieser Sitzung ist nicht gesperrt.",
    fallback:
      "Die Anfrage konnte nicht abgeschlossen werden. Bitte versuchen Sie es später erneut.",
  },
});

/**
 * Custom Turkish dictionary for 5-language tests.
 */
export const TR_AUTH_MESSAGES: AuthMessages = extendMessages(EN_AUTH_MESSAGES, {
  common: {
    submit: "Devam et",
    cancel: "İptal",
    save: "Kaydet",
  },
  signIn: {
    title: "Giriş yap",
    subtitle: "Bir giriş yöntemi seçin",
  },
  errors: {
    address_proof_required: "Giriş yapmak için e-posta adresinize gönderilen kodu girin.",
    challenge_required: "Devam etmek için robot olmadığınızı doğrulayın.",
    invalid_credentials: "Geçersiz kimlik bilgileri.",
    invalid_dpop_proof: "Bu istek için DPoP doğrulaması başarısız oldu.",
    fallback: "İstek tamamlanamadı. Lütfen daha sonra tekrar deneyin.",
  },
});

export const REFERENCE_AUTH_DICTIONARIES: AuthMessageDictionaries = builtInAuthMessages;

// Localized values and character patterns for the client and message tests.
export const LOCALE_EXAMPLES = {
  invalidLocale: "қазақ",
  invalidLocaleVariant: "ru-КЗ",
  signInTitle: "Вход в портал",
  notice: "Правила пользования сервисом.",
  permission: "Публикация книг",
  incorrectCredentials: "Проверьте читательский билет и пароль.",
  originalTitle: "Вход в систему",
  invalidTag: "ru-КЗ",
  codeTopic: /код|code|kod/i,
  robotTopic: /робот|robot/i,
  kazakhLetters: /[әіңғүұқөһ]/i,
} as const;
