# Руководство оператора `oxi-auth`

Практический runbook для запуска, обновления ключей, диагностики деградации и восстановления `oxi-auth-server` в эксплуатации.

Связанные документы:
- [docs/events.md](events.md) (контракт всех имён событий технического журнала)
- [docs/connect.md](connect.md) (подключение модуля к проекту)
- [docs/import.md](import.md) (универсальный перенос людей, паролей и сессий из старого проекта, `--dry-run`, отчёт и откат)
- [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md) (устройство S3-журнала стираний)
- [crates/oxi-auth-providers/src/breached/README.md](../crates/oxi-auth-providers/src/breached/README.md) (сбор и проверка файла слитых паролей)
- [README.md](../README.md) (обзор архитектуры и крейтов)

---

## 1. Запуск и флаги `oxi-auth-server`

Standalone-сервер запускается по принципу fail-closed: если отсутствует обязательный секрет, не пройдена проверка схемы/прав PostgreSQL или значение флага выходит за допустимые границы, процесс завершается с ошибкой и событием `server_failed`.

### Обязательные параметры для запуска HTTP-сервера

Для каждой установки задайте `OXI_AUTH_DEPLOYMENT_REALM` и не меняйте его после запуска. В `OXI_AUTH_ISSUER` укажите издателя пропусков, в `OXI_AUTH_AUDIENCE` укажите получателя. Сервер также проверяет следующие настройки.

1. **База данных PostgreSQL 19:** `OXI_AUTH_DATABASE_URL` (роль tenant-режима) и `OXI_AUTH_IDENTITY_DATABASE_URL` (роль identity-режима). Переключение на один общий логин возможно только явным флагом `--shared-login` (ослабляет изоляцию при SQL-инъекции, нужно только встроенным проектам с общей транзакцией).
2. **Файл ключей (`OXI_AUTH_KEYRING_FILE`):** JSON-файл из SOPS в tmpfs с секциями `access_jwt`, `id_jwt`, `sealing_keys` и `refresh_keys`.
3. **Соль псевдонимов (`OXI_AUTH_PSEUDONYM_SALT_FILE`):** файл со строкой длиной не менее 16 символов. Соль задаётся один раз для окружения и не меняется.
4. **Файл слитых паролей (`OXI_AUTH_BREACH_FILE`):** локальный бинарный файл, собранный командой `oxi-auth-server breach-file collect` (нулевой сетевой egress при проверке паролей). Если подсунуть тестовый список, сервер выдаст предупреждение `breach_test_list`, а `/readyz` вернёт `"breached_passwords": "test_list"`. В продакшене тестовый список запрещён.

### Полный справочник флагов и переменных окружения (`ServerConfig`)

#### Сеть, прокси и HTTP-таймауты

| Флаг CLI | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--bind` | `OXI_AUTH_BIND` | `127.0.0.1:8085` | Адрес и порт HTTP-слушателя (по умолчанию только loopback). |
| `--trusted-proxies` | `OXI_AUTH_TRUSTED_PROXIES` | пусто | Список IP/CIDR доверенных обратных прокси через запятую, которым разрешено передавать `X-Forwarded-For`. Если список пуст за прокси, все клиенты делят один лимит попыток (предупреждение `trusted_proxies_empty`). |
| `--trusted-origins` | `OXI_AUTH_TRUSTED_ORIGINS` | пусто | Разрешённые origin вида `https://host[:port]`, если фронтенд и auth-сервер живут на разных адресах. |
| `--trusted-networks` | `OXI_AUTH_TRUSTED_NETWORKS` | пусто | Список IP/CIDR доверенных сетей проекта через запятую (объединяется с сетями каждой организации при проверке `only_from_trusted`). |
| `--trusted-computer-idle-days` | `OXI_AUTH_TRUSTED_COMPUTER_IDLE_DAYS` | нет | Срок неактивности доверенного компьютера в днях (`1..=3650`), после которого фоновая задача автоматически отзывает его и пишет запись `auth.trusted_computer_revoked` (`actor = system`, `reason = idle_expired`) в `audit_log`. Без настройки автоотзыв выключен. |
| `--public-base-url` | `OXI_AUTH_PUBLIC_BASE_URL` | значение `--issuer` | Публичный базовый URL для проверки BFF `htu` и адреса сайта по умолчанию. |
| `--header-read-timeout-secs` | `OXI_AUTH_HEADER_READ_TIMEOUT_SECS` | `10` | Максимум секунд на получение заголовков HTTP-запроса (`1..=60`, защита от Slowloris). На тело активного запроса и простой keep-alive действует отдельный минимум `30` секунд. |

#### Идентификация сервиса, токены и TTL

| Флаг CLI | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--service-name` | `OXI_AUTH_SERVICE_NAME` | `oxi-auth` | Псевдоним сервиса в `/healthz` и телеметрии (`[a-z0-9][a-z0-9._-]{0,63}`). |
| `--deployment-realm` | `OXI_AUTH_DEPLOYMENT_REALM` | нет (обязательно) | Глобальный флаг (принимается и подкомандой `rewrap-secrets`). Непустой контекст окружения без крайних пробелов и управляющих символов; входит в HKDF и AAD шифрования секретов на диске. |
| `--residency` | `OXI_AUTH_RESIDENCY` | `gdpr` | Профиль комплаенса: `none`, `gdpr`, `kz-pd-strict`, `ru-fz152-strict`. В строгих профилях свободный текст логов заменяется на `[REDACTED_FREE_TEXT]`, а Resend и внешний OTLP без явного периметра запрещены. |
| `--deployment-slot` | `OXI_AUTH_DEPLOYMENT_SLOT` | нет | Слот выкладки для телеметрии: `blue`, `green`, `canary`, `primary`, `worker`, `local`. |
| `--release-digest` | `OXI_AUTH_RELEASE_DIGEST` | нет | Неизменяемый дайджест релиза (например `sha256:...`). |
| `--issuer` | `OXI_AUTH_ISSUER` | нет (обязательно) | Значение `iss` в выпускаемых JWT. |
| `--audience` | `OXI_AUTH_AUDIENCE` | нет (обязательно) | Значение `aud` в access-токенах. |
| `--access-token-cookie` | `OXI_AUTH_ACCESS_TOKEN_COOKIE` | нет | Опциональное имя `__Host-`-cookie (`HttpOnly; SameSite=Lax; Secure; Path=/`) для браузерного транспорта Bearer-токена. При входе, обмене или обновлении с DPoP сервер очищает эту cookie, возвращает access-токен в теле ответа и ставит refresh cookie. Включает единый fail-closed расчёт худшего случая бюджета браузерной cookie `<= 4096 B` (учитывая `cookie_name`, `issuer`, `audience`, `kid`, `alg`, `amr`, `membership_ver = u64::MAX`, DPoP `cnf.jkt` и лимит `client_id`) на старте, в `doctor` и при `SIGHUP`: `EdDSA` и компактный `ML-DSA-44` допустимы, переполняющий `ML-DSA-44` и любой `ML-DSA-65` отклоняются (`ML-DSA-65` разрешён только для заголовков `Authorization: Bearer` / `DPoP`). |
| `--access-ttl-secs` | `OXI_AUTH_ACCESS_TTL_SECS` | `900` | Время жизни access-токена в секундах (строго `60..=3600`, выход за пределы отклоняется на старте). |
| `--refresh-idle-ttl-secs` | `OXI_AUTH_REFRESH_IDLE_TTL_SECS` | `604800` (7 сут) | Таймаут неактивности сессии в секундах (строго `300..=31536000`, не больше `--refresh-absolute-ttl-secs`; время жизни cookie берётся как минимум из `idle` и `absolute`). |
| `--refresh-absolute-ttl-secs` | `OXI_AUTH_REFRESH_ABSOLUTE_TTL_SECS` | `2592000` (30 сут) | Абсолютное время жизни сессии в секундах (строго `3600..=31536000`). |
| `--rp-id` | `OXI_AUTH_RP_ID` | `localhost` | WebAuthn Relying Party ID (домен для Passkeys). |
| `--rp-origin` | `OXI_AUTH_RP_ORIGIN` | значение `--public-base-url` / `--issuer` | WebAuthn Relying Party Origin URL. |

#### База данных PostgreSQL 19 и расчёт пулов

| Флаг CLI | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--database-url` | `OXI_AUTH_DATABASE_URL` | обязателен | DSN логина tenant-режима. |
| `--identity-database-url` | `OXI_AUTH_IDENTITY_DATABASE_URL` | обязателен без `--shared-login` | DSN логина identity-режима (вход, восстановление, ключи, стирание). |
| `--shared-login` | `OXI_AUTH_SHARED_LOGIN` | `false` | Использовать один логин для обоих режимов (несовместимо с `--identity-database-url`). |
| `--schema` | `OXI_AUTH_SCHEMA` | `oxi_auth` | Схема PostgreSQL для данной копии модуля. |
| `--tenant-role` | `OXI_AUTH_TENANT_ROLE` | нет (`<schema>_tenant`) | Роль NOLOGIN для tenant-транзакций. |
| `--identity-role` | `OXI_AUTH_IDENTITY_ROLE` | нет (`<schema>_identity`) | Роль NOLOGIN для identity-транзакций. |
| `--tenant-setting` | `OXI_AUTH_TENANT_SETTING` | `app.tenant_id` | GUC-переменная PostgreSQL с текущим `tenant_id`. |
| `--permissions-file` | `OXI_AUTH_PERMISSIONS_FILE` | нет | JSON-файл каталога прав проекта (обязан быть одинаковым для `migrate` и сервера). |

Дополнительные параметры подкоманды `migrate`:

| Флаг CLI (`migrate`) | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--migrator-database-url` | `OXI_AUTH_MIGRATOR_DATABASE_URL` | обязателен без `--print-roles` | DSN логина-владельца схемы (используется только командой `migrate`, никогда не передаётся HTTP-серверу). |
| `--audit-keep-months` | `OXI_AUTH_AUDIT_KEEP_MONTHS` | без изменений | Срок хранения партиций `audit_log` в месяцах (`0` хранит бессрочно). |
| `--lock-wait-secs` | нет | `30` | Сколько секунд ждать параллельную миграцию той же схемы. |
| `--print-roles` | нет | `false` | Печатает SQL создания ролей `NOLOGIN` без паролей и завершается (требует `--tenant-login`). |
| `--tenant-login` | нет | нет | Имя логина PostgreSQL за `--database-url`, используется вместе с `--print-roles`. |
| `--identity-login` | нет | нет | Имя логина PostgreSQL за `--identity-database-url`, используется вместе с `--print-roles` без `--shared-login`. |

**Правила TLS для PostgreSQL:**
- Для loopback (`127.0.0.1`, `::1`, `localhost`) или Unix-сокета TLS не требуется.
- Для любого удалённого хоста PostgreSQL обязателен `sslmode=verify-full` или `sslmode=verify-ca`. Параметр `hostaddr=` запрещён (иначе обходит проверку имени хоста в сертификате).

**Размеры пулов БД в `oxi-auth-server`:**
- HTTP-сервер вызывает `database.connect(20)`:
  - с раздельными логинами: tenant-пул `20` соединений, identity-пул `10` соединений (`max_connections / 2`), плюс `1` выделенное соединение фонового писателя отказов (`Refusals`) и `1` выделенное соединение побочного identity-пула (`side_identity` для независимых счётчиков попыток, OTP и проверки живости ключей Operator), итого `32` соединения на одну копию сервера;
  - с `--shared-login`: общий пул `20` соединений + `1` на писатель отказов + `1` на побочный identity-пул (`side_identity`), итого `22` соединения на копию.
- Служебные CLI-команды открывают маленькие пулы (`2` для `revoke-key`, `account`, `check-contacts`; `4` для `bootstrap`, `rewrap-secrets`).
- На старте сервер проверяет два порога:
  - если максимальный размер пула меньше `10`, пишется `database_pool_small`;
  - если две копии сервера (для выкладки blue/green) не помещаются в доступные соединения PostgreSQL (`2 * (pool_max + 2) > max_connections - superuser_reserved_connections - reserved_connections`), пишется `database_connections_short`.

#### Секреты, Valkey, пароли, почта и телеметрия

| Флаг CLI | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--keyring-file` | `OXI_AUTH_KEYRING_FILE` | обязателен | Глобальный флаг (принимается и подкомандой `rewrap-secrets`). Путь к JSON-файлу ключей в tmpfs. |
| `--providers-config-file` | `OXI_AUTH_PROVIDERS_FILE` | нет | JSON-файл OAuth-провайдеров, Telegram-ботов, BFF-ключей, списка сайтов и почты (SMTP или Resend). |
| `--sign-in-rules-file` | `OXI_AUTH_SIGN_IN_RULES_FILE` | нет | JSON-файл правил входа (`SignInRules`: способы входа, порядок, виды адресов, второй шаг, окно подтверждения, правило доверенного места). |
| `--pseudonym-salt-file` | `OXI_AUTH_PSEUDONYM_SALT_FILE` | обязателен | Файл с солью псевдонимов окружения. |
| `--valkey-url` | `OXI_AUTH_VALKEY_URL` | нет | Опциональный Valkey 9.2+ (`redis://...` или `rediss://...`). Ускоряет подсчёт краткосрочных попыток. |
| `--valkey-prefix` | `OXI_AUTH_VALKEY_PREFIX` | `oxi_auth` | Префикс ключей в Valkey. |
| `--breach-file` | `OXI_AUTH_BREACH_FILE` | обязателен | Локальный файл слитых паролей. |
| `--password-words` | `OXI_AUTH_PASSWORD_WORDS` | пусто | Стоп-слова проекта (бренды, названия), запрещённые в новых паролях. |
| `--password-min-length` | `OXI_AUTH_PASSWORD_MIN_LENGTH` | нет (`15`, или `8` при 2FA) | Минимальная длина нового пароля (`>= 8`). |
| `--imported-passwords` | `OXI_AUTH_IMPORTED_PASSWORDS` | `false` | Разрешить вход по импортированным хэшам старого проекта (заменяются при первом успешном входе). Отключить после завершения миграции. |
| `--password-max-wait-secs` | `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` | `10` | Максимум ожидания в очереди Argon2id (`1..=60`). При переполнении клиенту сразу уходит `503` без списания попытки (`password_queue_full`). |
| `--password-parallel` | `OXI_AUTH_PASSWORD_PARALLEL` | по ядрам и 1/4 RAM | Лимит параллельных хэширований Argon2id. |
| `--time-zone` | `OXI_AUTH_TIME_ZONE` | `UTC` | Часовой пояс для отметок времени в письмах (например `UTC`). |
| `--new-device-letters` | `OXI_AUTH_NEW_DEVICE_LETTERS` | `false` | Отправлять письмо безопасности при входе с нового устройства. |
| `--tell-unknown-address` | `OXI_AUTH_TELL_UNKNOWN_ADDRESS` | `false` | Явно сообщать при запросе кода, что адрес не найден (раскрывает наличие аккаунта). |
| `--addresses-by-employee-only` | `OXI_AUTH_ADDRESSES_BY_EMPLOYEE_ONLY` | `false` | Запретить пользователям самостоятельно менять адреса (меняет только сотрудник). |
| `--phone-country` | `OXI_AUTH_PHONE_COUNTRY` | `KZ` | Двухбуквенный код страны для номеров без `+`. |
| `--otlp-grpc-endpoint` | `OXI_AUTH_OTLP_GRPC_ENDPOINT` | нет | Адрес OTLP gRPC (например `http://127.0.0.1:4317`). |
| `--telemetry-perimeter-file` | `OXI_AUTH_TELEMETRY_PERIMETER_FILE` | нет (`LocalDefault`) | JSON-файл allowlist периметра `ProjectIsolated` (обязателен для OTLP в профилях `kz-pd-strict` и `ru-fz152-strict`). |
| `--erasure-journal-file` | `OXI_AUTH_ERASURE_JOURNAL_FILE` | нет | JSON-файл конфигурации S3-журнала стираний (`oxi-auth-journal`). Включает фоновый воркер стираний и проверку журнала на `/readyz`. |
| `--erasure-base-mark` | `OXI_AUTH_ERASURE_BASE_MARK` | обязателен при `--erasure-journal-file` | Ожидаемый UUID `erasure_base.mark` (fail-closed: без него сервер с журналом не стартует). Несовпадение после восстановления БД сразу закрывает `/readyz` кодом `503`. |
| `--erasure-people` | `OXI_AUTH_ERASURE_PEOPLE` | значение `--schema` | Имя вида субъектов в строках журнала стираний (`SealWith::people`). |
| `--operator-socket` | `OXI_AUTH_OPERATOR_SOCKET` | нет | Путь к Unix-сокету `OperatorDoor` для административного доступа роли Operator. |

#### Дверь оператора (`OperatorDoor`) и права сокета `0750` / `0660`

Роль Operator не принимается на обычном HTTP-порту: попытка передать ключ Operator через публичный порт немедленно отклоняется с событием `operator_key_outside`. Для доступа оператора поднимается отдельный Unix-сокет `OXI_AUTH_OPERATOR_SOCKET`:

1. **Каталог сокета (`0750` или `2750`):**
   - Каталог обязан принадлежать пользователю, от которого работает сервер, быть недоступным для записи группе и полностью закрытым для `others`.
   - При открытии сокета `OperatorDoor` проверяет биты прав каталога маской `mode & 0o027 == 0`. Если каталог открыт шире (например `0755` или `0770`), дверь не откроется, в журнал уйдёт `operator_door_failed`, при этом основной HTTP-сервер продолжит работать.
   - Рекомендуемое создание каталога (с setgid `2750`, чтобы файлы наследовали группу оператора):
     ```sh
     install -d -m 2750 -o oxi-auth -g operator-door /run/oxi-auth-door
     ```
2. **Файл сокета (`0660`):**
   - После `bind()` сервер сам выставляет на файл сокета права `0660` (`rw-rw----`), поэтому подключаться к нему может только владелец процесса и участники выделенной группы `operator-door`.
   - При выкладке двух версий рядом (blue/green) каждой реплике нужно своё имя файла (например `/run/oxi-auth-door/blue.sock` и `/run/oxi-auth-door/green.sock`), иначе новая реплика увидит занятый сокет.
3. **Управление жизненным циклом двери:**
   - Пока в БД нет действующего ключа Operator, сокет не открывается. После выпуска ключа через `oxi-auth-server operator-key issue --key-file /dev/shm/key` (`--days` по умолчанию `90`, диапазон `1..=3650`) дверь открывается сама в течение 5 секунд без перезапуска (`operator_door_open`).
   - За 14 дней до истечения последнего ключа и далее раз в сутки пишется `operator_key_ends_soon`. Для плановой замены используется `oxi-auth-server operator-key replace --key <prefix> --key-file /dev/shm/key` (`--days 90`, перекрытие `--overlap-hours 24` по умолчанию, `--overlap-hours 0` отзывает старый сразу).
   - Подключение с рабочей станции или хоста оператора выполняется только через SSH-проброс сокета:
     ```sh
     ssh -N -L 127.0.0.1:8471:/run/oxi-auth-door/blue.sock project-server
     ```

### Основные подкоманды обслуживания

| Подкоманда | Назначение |
| --- | --- |
| `migrate` | Применить миграции, права, RLS и каталог прав. Флаг `--print-roles --tenant-login ... --identity-login ...` печатает SQL создания ролей без паролей; `--audit-keep-months N` задаёт срок хранения партиций `audit_log` (`0` хранит бессрочно). |
| `bootstrap` | Создать первую организацию и первого владельца с чтением пароля из файла (`--admin-password-file`), проверкой по `OXI_AUTH_BREACH_FILE` и обязательной MFA по умолчанию (`--require-mfa false` отключает). |
| `breach-file collect \| check \| test-list` | Собрать и проверить локальную базу слитых паролей. |
| `revoke-key` | Навсегда отозвать ключ подписи JWT (`--kid`, при аварии `--force`). |
| `operator-key issue \| replace \| revoke \| list` | Выпустить, планово заменить, отозвать или просмотреть ключи роли Operator для двери оператора (`OperatorDoor`). |
| `rewrap-secrets` | Переупаковать TOTP-секреты в БД под активный `sealing_key` батчами (`--batch-size`, `--max-batches`) или проверить остатки (`--check`). |
| `account reset-password \| replace-contact \| confirm-recovery \| ask-for-confirmation \| allow-from-anywhere \| add-trusted-network \| reopen-second-factor` | Аварийная помощь пользователю или организации (сброс пароля, замена контакта, подтверждение восстановления, снятие ограничения доверенного места, добавление доверенной сети, повторное открытие второго фактора). |
| `check-contacts` | Проверить ключи поиска email/телефонов после обновления правил нормализации (ничего не изменяет). |
| `openapi` | Вывести полную спецификацию OpenAPI 3.1 в stdout в формате JSON без подключения к БД. |
| `doctor` | Выполнить неразрушающую предполётную диагностику (конфиг, права файлов ключей `0600` и директории/сокета `OperatorDoor` `0660`, кольца ключей, бюджет браузерной куки `<= 4096 B`, правила входа, БД/миграции, покрытие стирания и расшифровку образцов TOTP); `--json` выводит машиночитаемый JSON, код возврата `0` при `ok == true` и `1` при любом `fail`. |
| `owner give` | Выдать роль владельца активному участнику организации, оставшейся без действующего владельца (`--tenant-id`, `--person-id` или `--identifier`, при наличии владельца `--force`). |
| `import-people rollback` | Универсальный перенос людей, паролей, контактов, ролей и согласий из старого проекта (`import-people [--dry-run] [--portion N]`) с присвоением `batch_id` и структурированным JSON-отчётом, или безопасная fail-closed отмена партии (`import-people rollback --batch-id <uuid> [--dry-run] [--skip-active]`); подробности в [docs/import.md](import.md). |
| `finish-import` | Завершить перенос из старого проекта: очистить временные таблицы `imported_person` и `exchanged_session` и вывести число оставшихся импортированных хэшей паролей. |
| `recover` | Проиграть внешний S3-журнал стираний после восстановления PostgreSQL из резервной копии (`--copy-made-at`, `--new-base-mark` или `--rotate-base-mark`, `--step-lease-secs`). |
| `acknowledge-journal-damage` | Зафиксировать ручное подтверждение оператора для одного повреждённого объекта журнала стираний (`--place`, `--note`). |
| `clear-recovery-stop` | Сбросить сохранённую остановку `TooShort` или `TwoLines` на открытом восстановлении и перемотать курсор журнала (`--recovery-id`, `--note`). |
| `confirm-holds` | Подтвердить проверку и восстановление удержаний (`holds`) для ожидающего стирания после восстановления БД (`--erasure-id`, `--recovery-id`). |

Дополнительные параметры подкоманды `import-people`:

| Флаг CLI (`import-people`) | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--dry-run` | нет | `false` | Пробный проход без единой записи в БД (также принимается псевдоним `--check`): проверяет входной поток JSONL, конфликты контактов/UUID, уже перенесённые записи и политики паролей, печатает структурированный JSON-отчёт. |
| `--portion` | нет | `200` | Сколько человек записывается в одной транзакции (`1..=2000`). Изменения прав в организации ждут на время записи порции с такими изменениями. |

Дополнительные параметры подкоманды `import-people rollback`:

| Флаг CLI (`import-people rollback`) | Переменная окружения | По умолчанию | Назначение и ограничения |
| --- | --- | --- | --- |
| `--batch-id` | нет | обязателен | UUID партии (`batch_id`), выданный командой `import-people`. |
| `--dry-run` | нет | `false` | Показать, какие записи партии могут быть откачены, а какие попадут в `skipped_active`, не записывая ничего в БД. |
| `--skip-active` | нет | `false` | Оставить уже вошедших или изменившихся людей нетронутыми и откатить только чистые записи партии (без флага при наличии активных людей откат прерывается fail-closed без записей). |

### Порядок остановки (`SIGTERM` / `SIGINT`)

При получении `SIGTERM` или `SIGINT` сервер пишет `server_stopping`, перестаёт принимать новые HTTP-соединения, даёт почтовому курьеру до `15` секунд (`LETTERS_LAST_CALL`) на завершение текущей отправки писем безопасности, останавливает фоновую синхронизацию ключей (`follow_keys`) и фонового воркера БД (`run_in_background`), закрывает пулы БД и сбрасывает буфер телеметрии. В systemd/Kubernetes таймаут `TimeoutStopSec` / `terminationGracePeriodSeconds` следует держать не ниже `30` секунд.

---

## 2. Ротация ключей без простоя

Файл ключей (`OXI_AUTH_KEYRING_FILE`) содержит четыре независимых контура и проверяется строго (`deny_unknown_fields`, ошибки указывают путь и строку, но никогда не выводят значения секретов):

```json
{
  "access_jwt": {
    "active_kid": "access-2026-12",
    "active_seed_hex": "<64 hex>",
    "staged_public_keys": [
      { "kid": "access-2027-01", "alg": "ML-DSA-44", "public_x_hex": "<2624 hex>" }
    ],
    "retired_public_keys": []
  },
  "id_jwt": {
    "active_kid": "id-2026-12",
    "active_seed_hex": "<64 hex>",
    "staged_public_keys": [],
    "retired_public_keys": []
  },
  "sealing_keys": {
    "active_key_id": "seal-v2",
    "active_key_hex": "<64 hex>",
    "overlap_keys": [{ "key_id": "seal-v1", "key_hex": "<64 hex>" }]
  },
  "refresh_keys": {
    "active_key_id": "refresh-v2",
    "active_key_hex": "<64 hex>",
    "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "<64 hex>" }]
  }
}
```

Поле `"alg"` в секциях `access_jwt`, `id_jwt` и в элементах `staged_public_keys`/`retired_public_keys` опционально и по умолчанию равно `"EdDSA"`. Для ключей `EdDSA` поле `"alg"` при сериализации/генерации опускается; для `"ML-DSA-44"` и `"ML-DSA-65"` поле `"alg"` пишется явно. Поддерживаемые значения: `"EdDSA"` (32-байтный seed / 64 hex, публичный ключ 32 байта / 64 hex, RFC 8037 `kty: "OKP"`), `"ML-DSA-44"` (32-байтный seed / 64 hex, публичный ключ 1312 байт / 2624 hex, RFC 9964 `kty: "AKP"`) и `"ML-DSA-65"` (32-байтный seed / 64 hex, публичный ключ 1952 байта / 3904 hex, RFC 9964 `kty: "AKP"`).

**Двухшаговое правило обновления при переходе на ML-DSA:**
1. Сначала обновите **все** реплики `oxi-auth-server` (и верификаторы `oxi-auth-verify` до `0.4.0+`) до версии с поддержкой ML-DSA (`RFC 9964 AKP`), оставляя файл ключей только на `EdDSA` (без поля `"alg"`).
2. Только после завершения обновления всех реплик и верификаторов добавляйте ключи `ML-DSA-44` или `ML-DSA-65` в файл ключей и БД (`signing_keys`). **Важно:** после активации ML-DSA ключа откат на версию с поддержкой только EdDSA невозможен без предварительного вывода ML-DSA ключа из активного кольца (ротации обратно на `EdDSA` без `"alg"`) и очистки ML-DSA строк из таблицы `signing_keys`.

Ключи `access_jwt` и `id_jwt` разделены по разным JWKS-эндпоинтам (`/.well-known/jwks.json` и `/.well-known/id-token-jwks.json`), могут одновременно публиковать ключи разных алгоритмов (`OKP` и `AKP`) для плавной криптоадаптивной ротации и не могут делить одинаковые `kid`. При включённом `--access-token-cookie` (`OXI_AUTH_ACCESS_TOKEN_COOKIE`) на старте, в `doctor` и при `SIGHUP` проверяется единая формула худшего случая браузерной cookie `<= 4096 B` (учитывая `cookie_name`, `issuer`, `audience`, длину `kid`, алгоритм, `amr`, `membership_ver = u64::MAX`, DPoP `cnf.jkt` и проверяемый лимит `client_id`): `ML-DSA-65` и переполняющие конфигурации `ML-DSA-44` отклоняются fail-closed (`ML-DSA-65` полностью разрешён для заголовков `Authorization: Bearer` и `DPoP`). При чтении запроса заголовок `Authorization` имеет строгий приоритет над cookie (без молчаливого отката на cookie), а DPoP-привязанный токен (`cnf.jkt`) в cookie всегда отклоняется с `401 invalid_dpop_proof` (cookie является строго Bearer-транспортом). После `SIGHUP` любая ошибка в файле отклоняется целиком (`key_file_*`), а сервер продолжает работать на прежних ключах в памяти.

### 2.1. Плановая ротация ключей подписи JWT (`EdDSA`, `ML-DSA-44`, `ML-DSA-65`)

Встроенные временные константы (`crates/oxi-auth-core/src/keys.rs`):
- кэш JWKS (`JWKS_MAX_AGE_SECS`): `300` секунд (5 минут);
- интервал синхронизации метаданных с PostgreSQL (`KEY_SYNC_INTERVAL_SECS`): `5` секунд;
- задержка перед началом подписи новым ключом (`SIGNING_START_DELAY_SECS`): `310` секунд (`300 + 2 * 5`);
- окно подписи отставшей реплики старым (`retired`) ключом (`RETIRED_SIGNING_SECS`): `86400` секунд (24 часа);
- хранение публичной части `retired`-ключа в JWKS (`RETIRED_KEY_RETENTION_SECS`): `90300` секунд (25 часов 5 минут: `86400 + 3600 + 300`).

**Пошаговый порядок (нулевой простой, включая переходы `EdDSA` <-> `ML-DSA-44` <-> `ML-DSA-65`):**

1. **Сгенерировать новую пару (`EdDSA`, `ML-DSA-44` или `ML-DSA-65`) (`N+1`) с новым уникальным `kid`.** Никогда не переиспользовать прежний `kid`: при несовпадении публичного ключа БД откажет с `key_rotation_mismatch` / `key_file_key_refused`.
2. **Опубликовать публичную часть (`staged_public_keys`).** Добавить `{ "kid": "<N+1>", "alg": "<alg>", "public_x_hex": "<64|2624|3904 hex>" }` в нужный домен (`access_jwt` или `id_jwt`) в SOPS-файле (для `EdDSA` поле `"alg"` можно опустить), перерендерить файл в tmpfs на **всех** репликах и послать `SIGHUP`:
   ```sh
   kill -HUP <pid>
   ```
   Убедиться в журнале каждой реплики в появлении `key_file_reloaded` и наличии нового `kid` в `/.well-known/jwks.json` (или `/.well-known/id-token-jwks.json`).
3. **Выдержать окно прогрева минимум 310 секунд (5 минут 10 секунд).** За это время кэши всех верификаторов (`oxi-auth-verify` 0.4.0+, поддерживающих RFC 9964 `AKP`) обновятся и начнут доверять ключу `N+1`. Если переключить активный ключ раньше, сервер сам удержит подпись на старом ключе (событие `next_key_waits`), а затем переключится автоматически после истечения 310 секунд.
4. **Перевести `N+1` в активный ключ.** Поставить `alg = "<alg>"`, `active_kid = "<N+1>"` и `active_seed_hex = "<seed N+1>"` (убрав его из `staged_public_keys` и оставив старый публичный ключ с его `"alg"` в `retired_public_keys`), перерендерить файл на всех репликах и послать `SIGHUP`.
5. **Проверить переход:**
   - в журнале нет `signing_with_retired_key`, `signing_key_rejected` и `no_signing_key`;
   - `/readyz` возвращает `200 OK`, оба поля `active_ed25519_signer` и `id_token_ed25519_signer` равны `"ok"`.
   - если какая-то реплика не получила новый файл, она будет писать `signing_with_retired_key` (повторяется каждые 10 минут) и остановит подпись через 24 часа; доставьте файл и отправьте ей `SIGHUP`.

### 2.2. Экстренный отзыв скомпрометированного ключа (`revoke-key`)

1. **Если ключ `N+1` уже предпубликован (прошло >= 310 секунд):**
   - переведите реплики на `N+1` через `SIGHUP`, затем отзовите скомпрометированный ключ:
     ```sh
     oxi-auth-server revoke-key --kid <compromised_kid>
     ```
   - команда напечатает JSON с `"revoked": true` и `revoked_at`. Все запущенные реплики увидят отзыв в течение 5 секунд (`KEY_SYNC_INTERVAL_SECS`) и немедленно уберут ключ из JWKS и из подписи.
2. **Если компрометация активного ключа требует немедленной остановки без готовой замены:**
   - команда без `--force` откажется отзывать единственный активный ключ (защита от случайного простоя);
   - для немедленного отзыва выполните:
     ```sh
     oxi-auth-server revoke-key --kid <compromised_kid> --force
     ```
   - предупреждение: пока не будет загружен новый ключ и не пройдут 310 секунд прогрева, подпись невозможна (`no_signing_key`, `/readyz` = `503`). Сразу положите новый ключ в `OXI_AUTH_KEYRING_FILE`, разошлите `SIGHUP` на все реплики и дождитесь выхода `/readyz` из `waiting: ... s` в `200 OK`.
3. Отозванный ключ никогда не возвращается в работу.

### 2.3. Ротация `sealing_keys` и `rewrap-secrets` без простоя

`sealing_keys` защищают хранимые в БД секреты TOTP (`totp_active` и `totp_pending`, включая истёкшие pending-записи до их очистки). Сервер при старте и при `SIGHUP` проверяет счётчики в БД, запрещает изменять байты уже загруженного `key_id` и делает self-test расшифровки по образцу на каждый используемый в БД `key_id`: при расхождении или раннем удалении ключа файл отвергается (`key_file_key_refused`).

**Пошаговый порядок:**

1. **Добавить новый ключ в `active_key_id`, сохранив старый в `overlap_keys`.**
   - В SOPS-файле: `sealing_keys.active_key_id = "seal-v2"`, `active_key_hex = "<новый>"`, в `overlap_keys` добавить `{ "key_id": "seal-v1", "key_hex": "<старый>" }`.
2. **Разложить файл на все реплики и отправить `SIGHUP` на каждую.**
   - Проверить `key_file_reloaded` на каждой копии. Новые и обновляемые TOTP-секреты сразу начнут шифроваться ключом `seal-v2`, а старые продолжат расшифровываться через `overlap_keys`.
3. **Запустить батчевую переупаковку в БД (`rewrap-secrets`) с тем же `--deployment-realm` (`OXI_AUTH_DEPLOYMENT_REALM`), что и на сервере:**
   ```sh
   oxi-auth-server \
     --database-url "$OXI_AUTH_DATABASE_URL" \
     --identity-database-url "$OXI_AUTH_IDENTITY_DATABASE_URL" \
     rewrap-secrets \
     --deployment-realm "$OXI_AUTH_DEPLOYMENT_REALM" \
     --keyring-file /run/secrets/keys.json \
     --batch-size 500
   ```
   - При большой базе можно ограничивать шаг флагом `--max-batches <N>` и запускать повторно. Команда безопасно прерывается по `SIGINT`/`SIGTERM` после текущего батча, печатая JSON-отчёт (`rewrapped_active`, `rewrapped_pending`, `expired_pending_removed`, `remaining_by_key`, `other_keys_remaining`, `missing_keys`).
4. **Проверить, что на старом ключе не осталось ни одной записи (`--check`):**
   ```sh
   oxi-auth-server \
     --database-url "$OXI_AUTH_DATABASE_URL" \
     --identity-database-url "$OXI_AUTH_IDENTITY_DATABASE_URL" \
     rewrap-secrets \
     --deployment-realm "$OXI_AUTH_DEPLOYMENT_REALM" \
     --keyring-file /run/secrets/keys.json \
     --check
   ```
   - Убедиться, что команда завершилась с кодом `0`, `"other_keys_remaining": 0`, `"missing_keys": {}`, `"unreadable_keys": {}`. Если остались записи на старом ключе (включая истёкшие `totp_pending`), значит какая-то реплика ещё не получила `SIGHUP` со свежим файлом или не выполнена очистка: обновите файл и повторите шаг 3.
5. **Удалить старый ключ из `overlap_keys`** и снова разослать `SIGHUP` на все реплики.

### 2.4. Ротация `refresh_keys` без простоя

Refresh-токены не хранятся в БД и вычисляются из строки `session` и ключа из `refresh_keys`.

1. Добавить новый ключ в `refresh_keys.overlap_keys` на **всех** репликах и отправить `SIGHUP` (чтобы любая реплика могла проверить токен, выданный соседом).
2. Переключить `refresh_keys.active_key_id` на новый ключ, перенести старый ключ в `overlap_keys` на всех репликах и отправить `SIGHUP`.
3. Держать старый ключ в `overlap_keys` не меньше `--refresh-absolute-ttl-secs` (по умолчанию 30 суток), после чего удалить и отправить `SIGHUP`. Более раннее удаление принудительно разлогинит держателей старых refresh-токенов (в журнале `refresh_key_unknown`).

---

## 3. Деградация и восстановление Valkey, PostgreSQL и бэкапа с `S3Journal`

### 3.1. `/healthz` против `/readyz`

Оба маршрута монтируются только в standalone-сервере (`build_router`).

| Проба | HTTP-код | Что проверяет | Как использовать |
| --- | --- | --- | --- |
| `GET /healthz` | Всегда `200 OK` | Только то, что HTTP-цикл процесса жив (`status: "ok"`, `service`, `timestamp`). Не ходит в PostgreSQL и Valkey. | Liveness probe (перезапуск зависшего контейнера). Не использовать для балансировки трафика. |
| `GET /readyz` | `200 OK` (`ready`) или `503` (`not_ready`) | `postgres_identity_rls`, `postgres_session_authority`, `active_ed25519_signer`, `id_token_ed25519_signer`, `breached_passwords` (`ok` / `test_list`). | Readiness probe балансировщика и gate выкладки blue/green. |

### 3.2. Деградация и восстановление Valkey

Valkey (9.2 или новее) является **опциональным ускорителем** краткосрочных счётчиков попыток. Длительные блокировки (серии неверных паролей и кодов 2FA) и всё постоянное состояние живут только в PostgreSQL.

- **Что происходит при отказе Valkey:**
  - Если Valkey недоступен на старте или отказал в работе, сервер один раз пишет `valkey_counting_failed` и переводит счётчики в PostgreSQL (`attempt_counts`) на `15` минут (`STAY_ON_FALLBACK = 900` секунд).
  - `/readyz` остаётся `200 OK`, сервис продолжает работать без простоя.
  - Переключение на 15 минут сделано намеренно, чтобы мигающий Valkey не сбрасывал короткие окна счётчиков по кругу.
- **Исключение на старте:** если подключён Valkey версии ниже `9.2` (нет команды `INCREX`), сервер откажется стартовать (ошибка конфигурации, не сетевой сбой).
- **Действия дежурного:**
  1. Проверить доступность узла Valkey, сеть, TLS-сертификат и учётные данные в `OXI_AUTH_VALKEY_URL`.
  2. Проконтролировать нагрузку на PostgreSQL (`attempt_counts`) и автовакуум на время работы без Valkey.
  3. После восстановления Valkey перезапуск `oxi-auth-server` не нужен: сервер автоматически вернётся на Valkey по окончании 15-минутного окна.

### 3.3. Деградация и восстановление PostgreSQL

PostgreSQL является единственным источником истины для пользователей, сессий, прав, ключей и аудит-лога.

- **Признаки отказа:** `/readyz` возвращает `503` с `postgres_identity_rls: "unavailable"` и `postgres_session_authority: "unavailable"`, в журнале появляются `postgres_unavailable`, `store_unavailable`, `signing_keys_unreadable`, `security_letters_stuck`, `audit_refusals_dropped`.
- **Действия дежурного:**
  1. Вывести недоступную реплику из балансировщика (если `/readyz` уже не сделал этого автоматически).
  2. Проверить состояние PostgreSQL: доступность порта/TLS, свободное место на диске, лимит `max_connections`, наличие долгих транзакций и блокировок в `pg_stat_activity` (особенно при `busy` и `audit_rotation_failed`).
  3. После восстановления PostgreSQL проверить:
     - `GET /readyz` вернулся в `200 OK`;
     - нет застрявших строк в `audit_log_rest` (при событии `audit_month_missing` проверить работу фоновой ротации партиций `audit_rotate()`);
     - если были события `audit_write_failed` или `audit_refusals_dropped`, зафиксировать в инциденте точное окно возможного пробела в `audit_log`.
  4. Если БД была не просто перезапущена, а **восстановлена из резервной копии** (на что указывает, в частности, `refresh_counter_behind`), немедленно перейти к процедуре раздела 3.4 и **не подавать пользовательский трафик** до проверки стираний и перевыпуска ключей.

### 3.4. Работа с `S3Journal` (`oxi-auth-journal`) при восстановлении из бэкапа PostgreSQL

После восстановления PostgreSQL из старой копии в таблицах могут оказаться люди, чьи данные уже были стёрты после создания бэкапа. Внешний журнал стираний (`oxi-auth-journal`, подключаемый как крейт хост-проекта) хранит подписанную цепочку строк в S3-совместимом хранилище (RustFS 1.0.5+ с версионированием и Object Lock `COMPLIANCE`) на **другой машине**, отдельно от БД (см. [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md)).

**Правила эксплуатации и восстановления:**

1. **Разделение прав доступа и контроль `erasure_journal_weak`:**
   - Приложение работает под ключом сервера без `s3:DeleteObjectVersion`, `s3:GetObjectRetention`, `s3:PutBucketObjectLockConfiguration`, `s3:PutBucketVersioning` и `s3:BypassGovernanceRetention`.
   - Отдельный ключ очистки используется только утилитой `Cleaner` (никогда не выдаётся HTTP-серверу).
   - На старте `S3Journal` сам проверяет ограничения своего ключа и наличие Object Lock `COMPLIANCE`, фиксируя любые лишние права событием `erasure_journal_weak`.
2. **Ротация HMAC-ключей журнала:**
   - Ключи подписи журнала (минимум 32 случайных байта каждый) хранятся по имени. Новый ключ становится `current`, а старые обязаны оставаться в конфигурации до тех пор, пока в журнале есть подписанные ими строки.
3. **Запрет очистки (`Cleaner`) во время чтения при восстановлении:**
   - Перед чтением журнала из восстановленной БД остановите все задания `Cleaner`: удаление старых строк во время последовательного чтения выглядит для читателя как повреждённая цепочка (`Unreadable`).
4. **Действия при восстановлении БД из резервной копии:**
   - Держите приложение закрытым от пользовательского трафика до завершения повторного применения стираний.
   - Прочитайте журнал через `S3Journal` с проверкой подписей, связей `chain/<20 digits>`, дайджестов `lines/<erasure-id>` и якоря `anchor/<20 digits>` (копия БД старше момента последнего якоря очистки не может быть проверена по журналу и должна быть отклонена).
   - Если читатель вернул `Unreadable` и событие `erasure_journal_damaged`: проверьте указанный объект (`place`) и его исходную версию в S3-бакете с Object Lock `COMPLIANCE` и расследуйте инцидент; никогда не пропускайте повреждённый объект автоматически.
   - После повторного применения всех стираний выпустите новые ключи подписи (`access_jwt` / `id_jwt`) и `refresh_keys`, чтобы сессии и токены, созданные после момента бэкапа или принадлежавшие стёртым людям, не действовали, и только затем откройте трафик.

**Сохранение внутренних идентификаторов после стирания (`Treatment::KeepNumber`):**

После завершения стирания все учётные данные, контакты, согласия, сессии и профильные поля (`display_name`, `locale`, `reason` и т.п.) удаляются или очищаются шагами модуля. Вместе с тем таблицы `audit_log`, `event_outbox`, `role_assignment`, `delegation`, `delegation_subject`, `delegation_end`, `subject_receipt`, `access_key`, `access_key_end`, `person_merge`, `erasure_request`, `erasure_book`, `erasure_step_run` и `erasure_person` обрабатываются по правилу `Treatment::KeepNumber`: их строки не удаляются и сохраняют только случайный внутренний UUID без персональных данных (а также технические статусы и метки времени). Это необходимо для целостности журнала аудита и истории отзывов ключей/делегирований, сохранения порядка слияний (`person_merge`) и идемпотентного повторного проигрывания стираний после восстановления БД из резервной копии (`erasure_*`). Срок хранения этих технических записей дополнительно ограничен регламентной очисткой: партиции `audit_log` удаляются по политике `--audit-keep-months` (`OXI_AUTH_AUDIT_KEEP_MONTHS`), а доставленные записи `event_outbox` очищаются через 7 дней. Хост-проект, встраивающий модуль, обязан зарегистрировать собственные шаги `ErasureStep` для всех своих доменных таблиц с персональными данными и явно отразить сохранение обезличенных технических UUID (`Treatment::KeepNumber`) и выбранный срок хранения `audit_log` в своей политике удаления данных.

---

## 4. Реакция дежурного на каждое `error` и `warn` событие из `docs/events.md`

Все события технического журнала описаны в [docs/events.md](events.md). В профилях `gdpr`, `kz-pd-strict` и `ru-fz152-strict` текст сообщения скрыт (`[REDACTED_FREE_TEXT]`), поэтому алерты и поиск всегда настраиваются по постоянному имени `name` с корреляцией по полям `trace_id`, `route_template`, `error_category` и `status_class`.

Ошибки пользователей (неверный пароль, просроченный код) не попадают сюда как `error`/`warn`: они фиксируются в `audit_log` PostgreSQL и видны в техническом журнале лишь как `status_class: "4xx"`.

### 4.1. Жизненный цикл сервера

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `server_failed` | `error` | Критично (алерт) | Прочитать строку `oxi-auth-server fatal error:` в stderr/журнале контейнера. Частые причины: отсутствует обязательный секрет/файл, провалилась проверка ролей/миграций БД (`oxi-auth-server migrate`), невалидный флаг запуска или занятый порт. |
| `breach_test_list` | `warn` | Высокая в проде (алерт) | Сервер работает на тестовом списке слитых паролей (пароли не защищены от утечек). Собрать реальный файл через `breach-file collect`, выставить `OXI_AUTH_BREACH_FILE` и перезапустить реплики. |
| `secret_file_permissions_wide` | `warn` | Высокая (алерт) | Файл доступен остальным пользователям на чтение или исполнение (`mode & 0o007 != 0`). Ограничьте доступ до `0600` или `0400`. Для сервисной группы допустимы `0640` и `0440`. При праве записи у группы или остальных пользователей сервер отклоняет файл. |
| `mail_not_configured` | `warn` | Средняя | В `OXI_AUTH_PROVIDERS_FILE` отсутствует секция `mail`: OTP-коды, приглашения и письма безопасности не отправляются. Настроить SMTP или Resend (в `kz-pd-strict`/`ru-fz152-strict` только локальный SMTP), если проекту нужна почта. |
| `trusted_proxies_empty` | `warn` | Средняя | Не задан `OXI_AUTH_TRUSTED_PROXIES`. Если сервис стоит за обратным прокси/Ingress, все клиенты делят один IP и один лимит попыток. Прописать CIDR прокси и перезапустить. |
| `client_address_missing` | `warn` | Высокая | Встречается только при встраивании роутера в свой сервис без `into_make_service_with_connect_info::<SocketAddr>()`. Все пользователи попадают в один счётчик попыток. Исправить запуск Axum-сервера в коде проекта. |

### 4.2. Файл ключей (`SIGHUP`)

Все события ниже пишутся при ошибке перезагрузки файла ключей. Старые ключи в памяти при этом **сохраняются**, трафик не прерывается, но ротация не состоялась.

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `key_file_unreadable` | `error` | Высокая (алерт) | Проверить наличие файла `OXI_AUTH_KEYRING_FILE`, точку монтирования tmpfs, владельца и права чтения (обычно `0400`/`0440`), а также завершённость рендера SOPS. После исправления повторить `SIGHUP`. |
| `key_file_syntax_error` | `error` | Высокая (алерт) | Сломан синтаксис JSON или дублируется поле (часто при неатомарной записи файла). Писать файл только атомарным `rename` из временного файла в том же tmpfs, проверить JSON и повторить `SIGHUP`. |
| `key_file_unknown_field` | `error` | Высокая | В файле есть поле, неизвестное данной версии сервера (например, устаревшее поле `paseto_v4_public` или опечатка). Убрать лишнее поле и повторить `SIGHUP`. |
| `key_file_missing_field` | `error` | Высокая | Отсутствует обязательная секция или поле (`access_jwt`, `id_jwt`, `sealing_keys`, `refresh_keys`). Восстановить полную структуру и повторить `SIGHUP`. |
| `key_file_wrong_value` | `error` | Высокая | Неверный формат `kid`, неподдерживаемый `alg`, длина/формат hex-ключа (seed 64 hex; `public_x_hex` 64 hex для `EdDSA`, 2624 hex для `ML-DSA-44`, 3904 hex для `ML-DSA-65`) или попытка активировать `ML-DSA-65` для `access_jwt` при включённом `--access-token-cookie`. Исправить значение по номеру строки из сообщения и повторить `SIGHUP`. |
| `key_file_key_refused` | `error` | Высокая (алерт) | Причины: 1) попытка вернуть ранее отозванный/архивный `kid`, 2) другой публичный ключ под существующим `kid` или изменённые байты `key_hex` под уже загруженным `key_id` в `sealing_keys`/`refresh_keys`, 3) ошибка self-test расшифровки хранимых TOTP-секретов, 4) из `sealing_keys` убран ключ, которым ещё зашифрованы записи `totp_active`/`totp_pending` в БД. Для 1 и 2 создать новый ключ с новым `kid`/`key_id`; для 3 проверить `key_hex`; для 4 вернуть ключ в `overlap_keys`, выполнить `rewrap-secrets` до чистого `--check` и только потом удалить. |

### 4.3. Ключи подписи Ed25519

Повторяются в журнале каждые 10 минут, пока состояние сохраняется; по завершении проблемы пишется `signing_keys_in_order`.

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `no_signing_key` | `error` | Критично (алерт P1) | Нет ключа с правом подписи, `/readyz` = `503`, все входы и обновления токенов отказывают. Срочно выложить новый ключ в `OXI_AUTH_KEYRING_FILE` на все реплики, отправить `SIGHUP` и дождаться прогрева (310 секунд). |
| `signing_key_rejected` | `error` | Высокая (алерт) | Ключ в файле противоречит метаданным в таблице `signing_keys` PostgreSQL (например, конфликт публичной части для `kid`). Сгенерировать новый ключ с новым `kid`, выложить и послать `SIGHUP`. |
| `signing_keys_unreadable` | `error` | Критично (алерт) | Фоновая синхронизация (раз в 5 секунд) не смогла прочитать `signing_keys` из PostgreSQL. Реплика работает на старом кэше и **не узнает об отзыве ключей**. Восстановить PostgreSQL и проверить связь. |
| `new_key_waits` | `warn` | Средняя | Новый ключ опубликован в JWKS, но окно `SIGNING_START_DELAY_SECS` (310 секунд) ещё не прошло, старого активного ключа нет, `/readyz` держит `503` и показывает остаток секунд. Дождаться истечения таймера. |
| `signing_with_retired_key` | `warn` | Высокая | Данная реплика не получила новый файл ключей после ротации на соседях и подписывает `retired`-ключом (осталось <= 24 часа до остановки подписи). Доставить актуальный `OXI_AUTH_KEYRING_FILE` и отправить `SIGHUP`. |

### 4.4. Ошибки обработки HTTP-запросов

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `store_unavailable` | `error` | Критично (алерт) | Не ответил PostgreSQL или не удалось отправить обязательное письмо. Проверить наличие соседних `postgres_unavailable` или `mail_*` событий по тому же `trace_id` и восстановить соответствующую зависимость. |
| `background_jobs_dropped` | `error` | Высокая (алерт) | Очередь фоновых задач после ответа (поиск по имени проекта `PersonFinder` и фоновая отправка писем) переполнена или задачи превысили 30 секунд. Проверить перебор номеров по `POST /v1/auth/own/{way}/start`, скорость БД проекта и почтовый сервер. |
| `person_finder_failed` | `error` | Высокая (алерт) | Порт `PersonFinder` хост-проекта вернул ошибку или не ответил за 5 секунд (`error_category` = `upstream` или `timeout`). Проверить БД или сервис поиска карт/билетов хост-проекта и сетевую связность. |
| `busy` | `error` | Средняя (алерт при серии) | Конкурентное изменение прав той же организации не успело получить блокировку очереди; ничего не записано, повтор клиента успешен. При единичных событиях ничего не делать; при серии искать долгую транзакцию в `pg_stat_activity`. |
| `oauth_upstream_error` | `error` | Средняя (алерт при серии) | Внешний провайдер входа (Google, Apple, GitHub, Telegram, OIDC) не ответил или вернул сбой. Проверить доступность провайдера, исходящий TLS и сроки действия его секретов/сертификатов. |
| `merge_rule_failed` | `error` | Высокая (алерт) | Политика слияния записей хост-проекта (`MergePolicy`) не смогла ответить, слияние отклонено (`503`). Проверить сервис или обработчик `MergePolicy` в проекте и сетевую связность. |
| `password_hash_failed` | `error` | Критично (алерт) | Сбой Argon2id при хэшировании пароля. Проверить доступную RAM контейнера (OOM/лимиты памяти) и значение `--password-parallel`. |
| `password_queue_full` | `error` | Средняя (алерт при повторе) | Очередь Argon2id переполнена сверх `--password-max-wait-secs`; клиенты получили `503` без списания попытки. На одиночный пик реагировать не нужно; при регулярных повторах добавить CPU/реплики или аккуратно поднять `OXI_AUTH_PASSWORD_MAX_WAIT_SECS` и проверить наличие атаки перебором. |
| `password_check_unavailable` | `error` | Высокая (алерт) | Не удалось проверить новый пароль по `OXI_AUTH_BREACH_FILE`; пароль не сохранён (fail-closed). Проверить целостность файла командой `oxi-auth-server breach-file check --file ...`, права доступа и состояние диска/монтирования. |
| `serialization_error` | `error` | Высокая (алерт) | Не удалось декодировать/закодировать сохранённую запись БД или ответ. Сохранить `trace_id` и `route_template`, проверить версию схемы/данных и завести баг-репорт. |
| `sealing_error` | `error` | Критично (алерт) | Не удалось расшифровать запечатанный секрет (TOTP или запечатанный ответ). Проверить, что на **всех** репликах идентичны `sealing_keys` (включая `overlap_keys`) и `OXI_AUTH_DEPLOYMENT_REALM`. |
| `invalid_config` | `error` | Высокая (алерт) | Неверная или отсутствующая настройка для вызванного маршрута (`route_template`, 4xx). Сверить конфиг провайдеров/сайтов/почты/прав и исправить настройку. |
| `invalid_totp_config` | `error` | Высокая | Ошибка конфигурации TOTP-параметров. Исправить параметры TOTP и перепроверить маршрут. |
| `key_rotation_mismatch` | `error` | Высокая (алерт) | Противоречие между ключом в файле и `signing_keys` в PostgreSQL. Сравнить `kid` и публичные части, выпустить новый ключ с новым `kid`. |
| `request_failed` | `error` | Высокая (алерт) | Непредусмотренная внутренняя ошибка обработки запроса. Зафиксировать `trace_id`, `route_template` и `status_class`, завести баг-репорт. |

### 4.5. Верификатор токенов, пароли при входе и кросс-сайтовые запросы

В сервисе с `oxi-auth-verify` сигнал `access_keys_not_loaded` уровня `warn` требует срочной проверки DNS, TLS и доступа к `/.well-known/jwks.json`. Через час после последней успешной загрузки ключей сервис начнёт отвечать `503 keys_unavailable`.

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `imported_passwords_off` | `error` | Средняя | Пользователь со старым импортированным хэшем получил отказ при входе, потому что выключен `OXI_AUTH_IMPORTED_PASSWORDS`. Включить `OXI_AUTH_IMPORTED_PASSWORDS=true` на период миграции или предложить пользователю восстановление пароля. |
| `password_hash_not_replaced` | `warn` | Средняя | Старый импортированный хэш не удалось перезаписать на Argon2id после успешного входа (пользователь вошёл, следующая попытка повторит замену). Проверить доступность и блокировки PostgreSQL. |
| `password_advice_unavailable` | `warn` | Средняя | При входе не удалось проверить пароль по файлу утечек (вход прошёл, но совет сменить пароль не выдан). Проверить `OXI_AUTH_BREACH_FILE` и диск. |
| `origin_differs_from_host` | `warn` | Средняя | Изменяющий запрос отклонён, так как заголовки `Origin` и `Host` указывают на разные сайты. Если жалуются легитимные пользователи, проверить, что обратный прокси сохраняет `Host` и что сайт прописан в `OXI_AUTH_TRUSTED_ORIGINS` / `sites`. |

(Событие `cross_site_request` пишется на уровне `info`: одиночные срабатывания нормальны, всплеск может указывать на попытку CSRF-атаки.)

### 4.6. События безопасности

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `session_theft_detected` | `warn` | Высокая (алерт) | Повторно предъявлен старый refresh-токен вне окна ретрая или BFF-токен пришёл с чужой подписью; вся сессия закрыта. Одиночное событие возможно из-за сбойного мобильного клиента; серия событий означает кражу токенов, проверить `audit_log` тенанта (`refresh_token_reused`). |
| `second_factor_locked` | `warn` | Высокая (алерт) | 100 неверных кодов 2FA подряд при уже верном пароле; вход с неизвестных устройств заблокирован до подтверждения кодом по почте. Пользователю отправлено письмо. Серия событий указывает на целевую атаку с украденными паролями. |
| `password_locked` | `warn` | Средняя (алерт при всплеске) | 100 неверных паролей подряд; неизвестные устройства заблокированы, доверенные продолжают работать, пользователю ушло письмо. Массовые события означают credential stuffing, проверить `trusted_proxies` и трафик на периметре. |
| `operator_key_outside` | `error` | Критично (алерт P1) | Ключ роли Operator предъявлен на обычном сетевом порту вместо `OperatorDoor` (отклонён). Ключ либо утёк, либо попал в конфиг обычного клиента. Немедленно отозвать через `oxi-auth-server operator-key revoke --key ...` и провести расследование утечки. |
| `operator_door_failed` | `error` | Высокая (алерт) | Есть рабочий ключ Operator, но сокет `OperatorDoor` не открылся (остальной сервис работает). Проверить права каталога (`0750`/`2750`), владельца, группу и отсутствие конфликта имени сокета с другой репликой. |
| `operator_door_shut_by_term` | `error` | Высокая (алерт) | Истёк срок последнего ключа Operator, дверь оператора закрыта. Выпустить новый ключ командой `oxi-auth-server operator-key issue --key-file /dev/shm/key` на сервере (дверь откроется за 5 секунд). |
| `operator_key_ends_soon` | `warn` | Средняя (тикет) | Последний ключ Operator истекает в ближайшие 14 дней (повторяется раз в сутки). Выполнить плановую замену через `oxi-auth-server operator-key replace --key <prefix> --key-file /dev/shm/key`. |

### 4.7. Почта и письма безопасности

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `security_letters_stuck` | `error` | Критично (алерт) | Курьер не может прочитать очередь `security_letter` из PostgreSQL (повторяет каждые 30 секунд). Восстановить доступность PostgreSQL. |
| `leaving_entrance_finish_failed` | `warn` | Средняя | Не удалось завершить отложенное удаление контакта или внешнего аккаунта для одного человека; пакет продолжил обработку остальных. Проверить логи PostgreSQL и блокировки, следующий проход повторит попытку автоматически. |
| `security_letter_expired` | `warn` | Высокая (алерт) | Письма безопасности не удалось доставить за 24 часа и они удалены (без секции `mail` событие приходит ежедневно). Проверить предшествующие события `mail_*` или настроить секцию `mail`. |
| `mail_server_unreachable` | `warn` | Высокая (алерт) | Нет TCP-соединения с SMTP/Resend или обрыв. Проверить почтовый сервер, DNS и сетевые правила. |
| `mail_server_timeout` | `warn` | Высокая | Почтовый сервер не уложился в таймаут (письмо могло успеть уйти). Проверить задержки SMTP/Resend и при необходимости увеличить `timeout_secs` в конфиге почты. |
| `mail_deferred` | `warn` | Средняя | Временный отказ почтового сервера (`4xx` / rate limit). Подождать автоповтора; если длится, проверить квоты и лимиты на почтовом шлюзе. |
| `mail_encryption_failed` | `warn` | Высокая (алерт) | Не удалось установить TLS или не прошёл сертификат. Проверить `host`, `encryption` и `trusted_ca_file` в секции `mail`, а также срок действия сертификата SMTP. |
| `mail_credentials_refused` | `warn` | Высокая (алерт) | Почтовый сервер отклонил логин/пароль или API-ключ. Обновить учётные данные в `OXI_AUTH_PROVIDERS_FILE`. |
| `mail_sender_refused` | `warn` | Высокая (алерт) | Сервер не разрешает отправку с адреса `sender`. Разрешить отправителя на SMTP/Resend или сменить адрес `sender` в конфиге. |
| `mail_sender_missing` | `warn` | Высокая | Ни у места, ни у проекта не задан адрес отправителя. Добавить `sender` в секцию `mail`. |
| `mail_recipient_refused` | `warn` | Низкая (алерт при серии) | Адрес получателя невалиден или отклонён сервером. Одиночные случаи вызваны опечатками пользователей; при всплеске проверить репутацию IP и настройки релея. |
| `mail_content_refused` | `warn` | Высокая | Почтовый сервер отверг содержимое письма (спам-фильтр/политика). Проверить шаблоны писем, SPF/DKIM/DMARC и репутацию домена. |
| `mail_template_failed` | `warn` | Высокая (алерт) | Отсутствует или сломан шаблон письма для вида/языка. Исправить шаблон и выкатить обновление. |
| `mail_data_mismatch` | `warn` | Высокая | Данные письма не соответствуют его типу. Завести баг-репорт. |
| `mail_subject_invalid` | `warn` | Высокая | В теме письма обнаружен перенос строки или управляющий символ. Проверить шаблоны/название сервиса и завести баг-репорт. |
| `mail_duplicate` | `warn` | Информационно | Письмо с таким idempotency-ключом уже принято провайдером. Действий не требуется. |
| `invitation_mail_failed` | `warn` | Высокая | Письмо с приглашением не удалось доставить почтовому серверу. Проверить соседнее событие `mail_*` и перевыпустить приглашение после восстановления почты. |

### 4.8. Хранилища (PostgreSQL, Valkey, аудит, outbox)

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `postgres_unavailable` | `error` | Критично (алерт P1) | `/readyz` не получил ответа от PostgreSQL и вернул `503`. Выполнить процедуру восстановления PostgreSQL (раздел 3.3). |
| `valkey_counting_failed` | `error` | Средняя (алерт) | Valkey отказал; счётчики переведены в PostgreSQL на 15 минут. Сервис продолжает работу. Восстановить Valkey (раздел 3.2). |
| `event_not_taken` | `error` | Высокая (алерт) | Проект не принял событие из `event_outbox`; последующие события ждут в очереди, пауза ретрая растёт до 5 минут. Исправить обработчик событий в хост-проекте и проверить, что очередь начала разбираться. |
| `audit_refusals_dropped` | `error` | Высокая (алерт) | Часть отказов не попала в `audit_log` (сбой БД или переполнение буфера отказов; пишется не чаще раза в 10 секунд и сводкой при остановке). Восстановить PostgreSQL, проверить нагрузку и зафиксировать окно пробела. |
| `audit_rotation_failed` | `error` | Высокая | Не удалось подготовить будущие месячные партиции `audit_log` (повтор через час, запас 3 месяца). Если повторяется, найти долгую транзакцию, удерживающую блокировку `audit_log` / `audit_log_rest` (часто резервное копирование или аналитический запрос). |
| `audit_month_missing` | `error` | Высокая (алерт) | Записи попали в `audit_log_rest`, потому что партиция месяца не создана (данные не потеряны). Проверить, почему не отрабатывает `audit_rotate()`, и сверить системные часы (NTP) на серверах. |
| `audit_write_failed` | `error` | Критично (алерт) | Действие пользователя не записалось в `audit_log`. Восстановить PostgreSQL и задокументировать время возможного пробела в аудит-логе. |
| `database_connections_short` | `warn` | Высокая | На старте обнаружено, что две копии сервера при деплое могут исчерпать `max_connections` PostgreSQL. Поднять `max_connections` (учитывая `superuser_reserved_connections` и `reserved_connections`) или уменьшить пулы проекта. |
| `database_pool_small` | `warn` | Средняя | Настроенный пул БД меньше 10 соединений, под нагрузкой запросы будут ждать. В продакшене увеличить размер пула минимум до 10. |
| `refresh_key_unknown` | `warn` | Высокая (алерт) | Получен refresh-токен, подписанный ключом, которого нет в `refresh_keys`. Сверить одинаковость `refresh_keys` (включая `overlap_keys`) на всех репликах и вернуть удалённый раньше срока ключ. |
| `refresh_counter_behind` | `warn` | Критично (если не было бэкапа) | Счётчик в refresh-токене новее, чем в строке `session`: таблица `session` откачена в прошлое. Если только что восстанавливали бэкап, ожидаемо (проверить завершение процедуры `recover`). Иначе расследовать несанкционированный откат или изменение таблицы. |
| `trusted_computer_idle_sweep_failed` | `warn` | Средняя | Фоновая очистка неактивных доверенных компьютеров завершилась ошибкой и повторится не позже чем через минуту. Если повторяется, проверить доступность PostgreSQL и блокировки на `trusted_computer` / `audit_log`. |

### 4.9. Журнал стираний (`oxi-auth-journal`)

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `erasure_journal_damaged` | `error` | Критично (алерт P1) | Объект в S3-журнале не совпадает с подписью/цепочкой или был перезаписан/удалён; новые стирания остановлены. Проверить место (`place`) и исходную версию в бакете с Object Lock `COMPLIANCE` и расследовать инцидент (раздел 3.4). |
| `erasure_journal_weak` | `warn` | Высокая (алерт) | Журнал работает, но стартовая самопроверка обнаружила лишние права у ключа сервера (например `s3:DeleteObjectVersion` или изменение Object Lock) либо отключённый Object Lock `COMPLIANCE`. Урезать права ключа сервера по таблице в [crates/oxi-auth-journal/README.md](../crates/oxi-auth-journal/README.md) и включить Object Lock. |
| `erasure_journal_damage_acknowledged` | `warn` | Высокая (аудит) | Оператор явно зафиксировал подтверждение повреждённого объекта в журнале стираний командой `acknowledge-journal-damage`. Сохранить запись об инциденте; повторное изменение этого объекта снова остановит журнал. |
| `erasure_journal_unreachable` | `warn` | Высокая (алерт) | S3-журнал не отвечает. Сервис продолжает обслуживать людей (`ready_without_journal`), но новые стирания не стартуют. Восстановить доступность S3-хранилища и сети. |
| `erasure_sending_stalled` | `warn` / `error` | Высокая (алерт) | Запечатанное стирание застряло в стадии `sending` (журнал не подтвердил запись или вернул квитанцию от другой строки; данные пользователя ещё не удалены). Проверить доступность и целостность S3-журнала; при временном сбое сервер повторит отправку сам. |
| `erasure_step_keeps_failing` | `error` | Высокая (алерт) | Шаг стирания упал 3 раза подряд и удерживает завершение стирания. Проверить статус стирания и сбойное хранилище/шаг, починить причину отказа. |
| `erasure_recovery_needed` | `error` | Критично (алерт P1) | Изменилась метка `erasure_base.mark` или в журнале есть строки, отсутствующие в БД; `/readyz` вернул `503`. Выполнить `oxi-auth-server recover` (раздел 3.4). |
| `erasure_replay_stopped` | `error` | Критично (алерт P1) | Проигрывание журнала остановлено на повреждённой, недостающей или конфликтующей строке; `/readyz` остаётся `503`. Разобрать причину (`unreadable_line`, `journal_too_short` или `conflicting_lines`) и пройти шаги из раздела 3.4. |
| `erasure_recovery_stop_cleared` | `warn` | Высокая (аудит) | Оператор явно сбросил сохранённый `ReplayStop` и перемотал курсор чтения журнала командой `clear-recovery-stop`; `/readyz` остаётся `503` до завершения `recover`. Повторно запустить `oxi-auth-server recover` и проверить результат. |

### 4.10. Телефония (звонок и запасное SMS)

| Событие (`name`) | Уровень | Срочность | Реакция дежурного |
| --- | --- | --- | --- |
| `phone_call_fallback` | `warn` | Средняя (алерт при росте доли) | Основной звонок или flash-call не прошёл либо не уложился в таймаут, код автоматически отправлен запасным SMS. Единичные срабатывания нормальны; при росте доли проверить доступность и таймаут основного голосового шлюза. |
| `phone_delivery_failed` | `error` | Высокая (алерт) | Код на телефон не доставлен ни звонком, ни запасным SMS. Проверить оба телеком-провайдера, учётные данные, лимиты и баланс аккаунтов. |
