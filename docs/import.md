# Универсальный перенос людей, паролей и сессий из старого проекта

`oxi-auth` предоставляет универсальный порт переноса (`ImportStore` + `ImportAdapter` в `oxi-auth-core`, `store::import_people_batch` / `store::rollback_import_batch` в `oxi-auth-pg` и команды `oxi-auth-server import-people` / `import-people rollback` / `finish-import`) для постепенной миграции любого существующего проекта без остановки сервиса.

Канонический поток JSONL `v = 1` (`ImportLine`) — первый готовый адаптер (использован для переноса схем `1.x`). Проект со своей схемой может либо выгрузить записи в JSONL `v = 1`, либо реализовать трейт `ImportAdapter` поверх своих строк и вызывать `ImportStore` / `store::import_people_batch` напрямую в общей транзакции PostgreSQL.

---

## 1. Подготовка перед запуском

1. Примените миграции (`oxi-auth-server migrate`) и создайте организации, места, роли и версии документов согласий, на которые ссылается выгрузка.
2. Задайте переменные окружения подключения и постоянную соль псевдонимов:
   - `OXI_AUTH_DATABASE_URL` (роль tenant)
   - `OXI_AUTH_IDENTITY_DATABASE_URL` (роль identity)
   - `OXI_AUTH_PSEUDONYM_SALT_FILE` (файл соли длиной не менее 16 символов; не меняется между запусками переноса)
3. Включите приём перенесённых хэшей паролей на сервере: `OXI_AUTH_IMPORTED_PASSWORDS=true`. Принимаются только хэши Argon2id v19 в пределах политики (`<= 64 MiB`, `<= 4` потока, `m * t <= 3 * 64 MiB`, дайджест `>= 16` байт); неподходящие хэши (`bcrypt`, plaintext, завышенные параметры) не сохраняются и отражаются в `left_out.password_not_accepted`.

---

## 2. Универсальный формат обмена (пример адаптера `v = 1` JSONL)

На вход `import-people` подаётся поток JSON Lines: по одной строке JSON на человека (максимум 1 МиБ на строку). Каждая строка описывает полное текущее состояние человека, а не дельту. Неизвестные или пропущенные обязательные поля отклоняются, чтобы сбой выгрузки не мог случайно удалить контакты или роли. Отчёт содержит только UUID, счётчики и постоянные коды причин — без имён, почты, телефонов и паролей.

Пример строки активного пользователя (формат `1.x`, `v = 1`):

```json
{
  "v": 1,
  "id": "01900000-0000-7000-8000-000000000001",
  "state": "active",
  "name": "Dana Rider",
  "locale": "ru",
  "created_at": "2021-03-04T09:00:00Z",
  "contacts": [
    { "kind": "email", "value": "user@example.org", "proved_at": "2021-03-04T09:05:00Z" },
    { "kind": "email", "value": "old@example.org", "proved_at": "2020-01-10T09:00:00Z", "use": "former" }
  ],
  "password_hash": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "password_version": 1,
  "memberships": [
    {
      "organization": "01900000-0000-7000-8000-111111111111",
      "state": "active",
      "requires_second_factor": false,
      "roles": [
        { "role": "<role_uuid_or_code_or_owner>", "place": "01900000-0000-7000-8000-111111111111" }
      ]
    }
  ],
  "consents": [
    {
      "document": "terms",
      "organization": "01900000-0000-7000-8000-111111111111",
      "version": "2021-01",
      "language": "ru",
      "method": "checkbox_app",
      "accepted_at": "2021-03-04T09:05:00Z",
      "withdrawn_at": null
    }
  ]
}
```

Ключевые поля и состояния:

- `v`: версия формата (`1`).
- `id`: стабильный UUID человека из старого проекта (сохраняется неизменным, чтобы внешние ключи проекта продолжали ссылаться на него).
- `state`:
  - `"active"`, `"blocked"`
  - `{"leaving": {"asked_at": "...", "until": "..."}}`: ожидающее стирание с исходными датами (`until >= asked_at`).
  - `{"merged": {"into": "<target_uuid>"}}`, `"erased"`: передаются только `v`, `id` и `state`, без ПД.
- `contacts`:
  - `proved_at` с датой: подтверждённый адрес (`sign_in`).
  - `proved_at: null`: неподтверждённый адрес (`awaits_proof`); при первом входе по верному паролю сервер отправляет код подтверждения и отвечает `403 address_proof_required`.
  - `"use": "former"` (требует `proved_at`): прежний адрес объединённой записи, для входа не используется.
- `password_hash` сохраняется с префиксом `imported:`. После подтверждения адреса сервер заменяет хеш на собственный Argon2id при следующей успешной проверке пароля. Версия пароля сохраняется.

### Первый вход с неподтверждённой почтой и `SignInRules::staff_admin()`

На стенде для первого входа понадобились **два письма**, для следующего с того же устройства **ещё одно**. В этом сценарии у человека один почтовый адрес с `proved_at: null` и перенесённый хеш Argon2id. TOTP и passkey не подключены. Второй шаг требует сама политика `staff_admin()`, даже если в членстве указано `requires_second_factor: false`.

Все запросы ниже используют `POST`. До успешного завершения MFA сервер не создаёт сессию, не выдаёт токен доступа и не устанавливает cookie.

1. Передайте прежний пароль в `/v1/auth/login`. Сервер отправит первое письмо и вернёт `403 address_proof_required` с `challenge_id`. Хеш остаётся прежним.
2. Отправьте `challenge_id`, `purpose: address_validation` и `code` из первого письма в `/v1/auth/email-otp/verify`. Ответ `200` с `verified: true` подтверждает контакт. Адрес переходит из `awaits_proof` в `sign_in`, хеш ещё не меняется.
3. Повторите `/v1/auth/login` с тем же паролем. Сервер заменит перенесённый хеш и вернёт `202`, `mfa_required: true`, `mfa_challenge_id` и единственный метод `email_code`. Второе письмо этот запрос не отправляет.
4. Передайте `mfa_challenge_id` в `/v1/auth/mfa/email/start`. Сервер отправит второе письмо и вернёт `200` с отдельным `email_challenge_id`.
5. Передайте оба идентификатора MFA и `email_code` из второго письма в `/v1/auth/mfa/complete`. Ответ `200` содержит токен доступа и устанавливает cookie сессии.

При следующем входе начните с шага 3. Адрес уже подтверждён, хеш уже заменён. Даже с cookie устройства нужно запросить новый код MFA и завершить вход. Оба входа проверяет тест [`staff_admin_requires_separate_email_mfa_after_imported_address_proof`](../crates/oxi-auth-axum/tests/rooms/imported_passwords.rs).

---

## 3. Пробный проход (`--dry-run`), структурированный отчёт и боевая запись

Перед реальной записью всегда запускайте пробный проход (`--dry-run`, также поддерживается псевдоним `--check`). Он выполняется строго в read-only транзакциях PostgreSQL, **не записывает ни одной строки ни в одну таблицу БД**, проверяет входной JSONL, конфликты контактов и UUID, уже перенесённые записи и политики паролей:

```bash
oxi-auth-server import-people --dry-run < export.jsonl
```

Последняя строка stdout содержит структурированный JSON-отчёт без ПД:

```json
{
  "batch_id": null,
  "dry_run": true,
  "written": false,
  "lines": 5,
  "would_create": 3,
  "would_update": 0,
  "created": 0,
  "updated": 0,
  "already_imported": 0,
  "unchanged": 0,
  "skipped": 2,
  "conflicts": 1,
  "errors": 1,
  "refused": { "address_taken": 1, "missing_field": 1 },
  "kept": {},
  "left_out": { "password_not_accepted": 1 },
  "sign_in": { "password": 2, "code_only": 1 }
}
```

Ключевые поля отчёта:

- `batch_id`: `null` при `--dry-run`, UUID новой партии при боевой записи (сохраняется в `imported_person.batch_id`).
- `dry_run` / `written`: режим прогона (`true`/`false`).
- `would_create` / `would_update` и `created` / `updated`: плановые и фактически записанные изменения (при `--dry-run` значения `created` и `updated` всегда `0`).
- `already_imported` (`unchanged`): уже перенесённые записи без изменений.
- `skipped` = `conflicts + errors`: число отклонённых записей (разложено на конфликты данных и ошибки формата/ссылок, с полной расшифровкой в `refused`).
- `kept`: части записи, изменённые у нас после прошлого переноса и сохранённые без перезаписи.
- `left_out`: отброшенные некритичные поля (например `password_not_accepted`, некорректный контакт).
- `sign_in`: распределение способов входа после переноса (`password`, `code_only`, `password_and_proof`, `needs_help`, `no_membership`, `blocked`, `merged`, `erased`).

Боевая запись с порцией по умолчанию (`DEFAULT_PORTION = 200`):

```bash
oxi-auth-server import-people < export.jsonl
```

Сохраните возвращённый `batch_id` — по нему можно безопасно откатить эту партию до того, как пользователи начали входить.

---

## 4. Безопасная fail-closed отмена партии (`import-people rollback`)

Если в выгруженной партии обнаружилась ошибка, её можно откатить по `batch_id`. Сначала проверьте состав отката через `--dry-run`:

```bash
oxi-auth-server import-people rollback --batch-id <batch_uuid> --dry-run
```

Отмена работает строго по принципу **fail-closed**:

- Человек из партии считается пригодным к откату только если он **ни разу не входил** (`first_signed_in_at IS NULL`), не имеет ни одной сессии (`session`, `exchanged_session`), не менял `security_epoch`, профиль, пароль или контакты, не подключал 2FA/OAuth/PIN, не участвовал в слияниях (`person_merge`), стираниях (`erasure_request`), приглашениях/делегированиях/ключах, не обновлялся более поздней партией (`last_batch_id == batch_id`) и не является последним постоянным владельцем организации.
- По умолчанию (без `--skip-active`): если хотя бы один человек партии уже вошёл или изменился, команда **не изменяет ни одной строки в БД**, возвращает ненулевой код выхода и печатает JSON-отчёт с `"aborted": true` и точным списком `skipped_active` (UUID и коды причин):

```json
{
  "batch_id": "01900000-0000-7000-8000-999999999999",
  "dry_run": false,
  "found": 100,
  "eligible": 98,
  "rolled_back": 0,
  "aborted": true,
  "skipped_active": [
    { "person_id": "01900000-...", "reasons": ["signed_in", "has_sessions"] },
    { "person_id": "01900000-...", "reasons": ["contacts_changed"] }
  ]
}
```

- Чтобы оставить уже вошедших/изменившихся людей нетронутыми и откатить только чистые записи партии, передайте `--skip-active`:

```bash
oxi-auth-server import-people rollback --batch-id <batch_uuid> --skip-active
```

Для каждой пригодной записи в одной транзакции удаляются `contact`, `password_credential`, `consent_dossier`, одноразовые записи, `role_assignment`, `membership`, `imported_person` и `person`. Адреса и UUID освобождаются, поэтому исправленную выгрузку можно загрузить повторно с теми же UUID. Неизменяемый журнал `audit_log` не удаляется.

---

## 5. Замеренные характеристики на 200 000 человек

Показатели измерены на реальной PostgreSQL 19 (`database_tests::import_scale`):

| Показатель | Значение |
|---|---|
| Полная загрузка 200 000 человек | ~2 мин 25 с (~1 382 чел/с, линейно от 50k до 200k) |
| Память процесса импорта (RSS) | ~23 МиБ в потоке (пик 30.6 МиБ) |
| Объём базы PostgreSQL 19 | ~475 МиБ (tablespace ~497 МиБ) |
| Временная таблица `imported_person` | ~145 МиБ (полностью очищается в `finish-import`) |
| Ожидание очереди прав `tx.change_rights()` при `DEFAULT_PORTION = 200` | до 488 мс (транзакция обновления до 559 мс в худшем случае) |

---

## 6. Повторы, переезд адресов, статус `leaving` и обмен старых сессий

- **Повторы и обрыв посередине:** команду `import-people` можно повторять с тем же файлом сколько угодно раз. Уже перенесённые записи без изменений попадают в `already_imported`; локальные правки пользователя сохраняются (`kept`).
- **Переезд адреса между записями:** если адрес перешёл от A к B и строка B стоит раньше A, команда автоматически перепроверяет отложенные записи в конце прогона.
- **Ожидающее стирание (`leaving`):** создаёт реальный запрос `erasure_request` (`stage = 'waiting'`) пакетно через `import_waiting_erasures`, закрывает сессии и блокирует обмен старых токенов. Если пользователь отменил стирание у нас (`give_back`), повторный импорт не возвращает его в `leaving`.
- **Обмен и мост старых сессий (`exchanged_session`):** через порт `OlderSessionVerifier` доступны `POST /v1/auth/sessions/exchange` (под защитой multi-site `Host` middleware) и библиотечные вызовы `open_bridge_session`, `check_bridge_session`, `renew_bridge_session`, `close_bridge_session`. Обмен всегда запрещён при требовании 2FA, смене `security_epoch`, статусе `leaving`/`erased` и после `finish-import`.

---

Повторить обмен можно в течение пяти минут до первого обновления сеанса. Должны совпасть сайт, место, `client_id`, тип клиента (`browser` или `app`) и привязки к BFF и DPoP. При обязательном DPoP нужен заголовок `DPoP`. Для повтора клиент создаёт новое доказательство тем же ключом.

Мост повторно открывает только сеанс приложения с теми же сайтом, местом и `client_id` без привязок к BFF и DPoP. При несовпадении и обмен, и мост отказывают, сохраняя исходный сеанс.

## 7. Завершение переноса (`finish-import`)

После остановки старой системы выполните один раз:

```bash
oxi-auth-server finish-import
```

Команда очищает таблицы `imported_person` и `exchanged_session` и печатает JSON `{ "forgotten": N, "imported_passwords_left": M }`. Если `imported_passwords_left > 0`, команда завершается с ненулевым кодом выхода как напоминание держать `OXI_AUTH_IMPORTED_PASSWORDS=true` до замены оставшихся хэшей.
