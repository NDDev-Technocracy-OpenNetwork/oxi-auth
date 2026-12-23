-- What the last import from an older system wrote about a person, as digests made with the salt of
-- the server. The next import tells by it what was changed here, and `batch_id` / `last_batch_id`
-- allow fail-closed rollback of one batch before imported people sign in. A row goes away with an
-- erasure, a batch rollback, and all of them when the move is finished.
--
-- Also widens `contact` constraints so unproved contacts brought from an older system
-- (`awaits_proof`) can wait for proof together with the older password. Every row written by
-- `0.2.0`/`0.2.1` (`sign_in` or `former`) satisfies all three constraints. Validation runs in the
-- next migration transaction (`20261223050003_validate_contact_awaits.sql`) so reads are never
-- blocked.
-- oxi-auth:expand-contract contact.contact_use
-- oxi-auth:expand-contract contact.contact_former
-- oxi-auth:expand-contract contact.contact_awaits
SET LOCAL lock_timeout = '2s';

CREATE TABLE imported_person (
    person_id UUID PRIMARY KEY REFERENCES person (id),
    batch_id UUID NOT NULL,
    last_batch_id UUID NOT NULL,
    written JSONB NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX imported_person_batch ON imported_person (batch_id);

-- Fail-closed rollback of untouched people created in one import batch. Runs with the rights of
-- the migrator because `person`, `membership`, and `role_assignment` intentionally forbid direct
-- `DELETE` by working roles. Accessible ONLY to the identity role (never tenant or PUBLIC).
--
-- Contract between Rust (`rollback_import_batch`) and SQL (`rollback_imported_people`):
-- - Rust (`rollback_import_batch`) executes in strict lock order (`docs/architecture.md`):
--   `take_turn -> change_rights_of -> lock_people -> delete_identity_owned_rows -> rollback_imported_people`.
--   It holds the server HMAC salt (`ImportKey`), verifies `imported_person.written` digests for
--   `display_name`, `locale`, imported `status`, password version / `imported:` prefix, exact
--   `contact` standings / primary flags, and exact imported `membership` / `role_assignment` sets,
--   renders `RollbackReport` / `--dry-run`, enforces fail-closed abort without `--skip-active`,
--   and removes `auth_identity`-owned rows first.
-- - SQL (`rollback_imported_people`) enforces defense in depth on every call (including direct
--   calls by `auth_identity`):
--   1. Lock ordering (`docs/architecture.md`): acquires affected organization advisory queue locks
--      (`oxi-auth.organization.<schema>.<tenant_id>`) in ascending `tenant_id` order, then locks
--      target `person` rows in ascending `id` order (`FOR NO KEY UPDATE`, matching `lock_people`
--      so FK `FOR KEY SHARE` checks are never blocked and locks are never upgraded), and fails
--      closed (`55P03`) if memberships shifted into an unlocked organization before `person` locks
--      were taken — closing TOCTOU windows between checks and `DELETE`.
--   2. Untouched-person checks (`23514`): refuses `NULL` ids, requires matching `batch_id` and
--      `last_batch_id`, `first_signed_in_at IS NULL`, `status IN ('active', 'blocked')`,
--      `merged_into IS NULL`, untouched initial `security_epoch = 1` matching `written ->> 'epoch'`
--      (`person.security_epoch` defaults to `1`; any post-import sign-out, password reset, block,
--      merge, or erasure increments it to `> 1`), no inbound merges, no `erasure_request`, no
--      non-active (`suspended`/`ended`), bumped (`session_epoch <> 1` or `version <> 1`),
--      trusted-only, or recovery-pending memberships, and no manually granted / temporary /
--      revoked `role_assignment` rows.
--   3. Permanent-owner guard (`LastOwner`, `23514`): refuses to remove any permanent owner
--      (`is_owner`, `revoked_at IS NULL`, `expires_at IS NULL`, `membership.status = 'active'`) if
--      any affected organization would have no surviving active permanent owner (or no surviving
--      comeback permanent owner when removing a blocked owner) outside `p_people`.
--   4. Non-cascading foreign keys (which bypass RLS) refuse deletion if any row still exists in
--      `session`, `exchanged_session`, `person_merge`, `contact`, `password_credential`,
--      `consent_dossier`, `external_identity`, `totp_active`, `totp_pending`, `passkey`,
--      `screen_pin`, `invitation`, `personal_permission`, `delegation`, `access_key`, or one-time
--      tables.
CREATE FUNCTION rollback_imported_people(p_batch_id UUID, p_people UUID[])
RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT
AS $$
DECLARE
    module_schema CONSTANT TEXT := pg_catalog.current_schema()::TEXT;
    target_people UUID[];
    locked_orgs UUID[];
    org_id UUID;
    expected_count BIGINT;
    eligible_count BIGINT;
    deleted_count BIGINT;
BEGIN
    IF p_people IS NULL OR cardinality(p_people) = 0 THEN
        RETURN 0;
    END IF;

    IF EXISTS (SELECT 1 FROM unnest(p_people) AS u (id) WHERE u.id IS NULL) THEN
        RAISE EXCEPTION 'rollback refused: null person id in p_people'
            USING ERRCODE = '23514';
    END IF;

    SELECT COALESCE(array_agg(DISTINCT u.id ORDER BY u.id), ARRAY[]::UUID[])
    INTO target_people
    FROM unnest(p_people) AS u (id);

    expected_count := cardinality(target_people);
    IF expected_count = 0 THEN
        RETURN 0;
    END IF;

    -- Lock order (`docs/architecture.md`):
    -- 1. Organization advisory queues in ascending `tenant_id` order (same lock key as
    --    `AuthTx::change_rights` / `AuthTx::change_rights_of`).
    SELECT COALESCE(array_agg(DISTINCT m.tenant_id ORDER BY m.tenant_id), ARRAY[]::UUID[])
    INTO locked_orgs
    FROM membership m
    WHERE m.person_id = ANY (target_people);

    FOREACH org_id IN ARRAY locked_orgs LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'oxi-auth.organization.' || module_schema || '.' || org_id::TEXT,
                0
            )
        );
    END LOOP;

    -- 2. Target `person` rows in ascending `id` order (`FOR NO KEY UPDATE`, strictly per
    --    `docs/architecture.md`, avoiding conflicts with FK `FOR KEY SHARE` and avoiding lock
    --    upgrades from Rust's `lock_people`).
    PERFORM 1
    FROM person p
    WHERE p.id = ANY (target_people)
    ORDER BY p.id
    FOR NO KEY UPDATE;

    -- Fail closed if a concurrent transaction added a membership in an unlocked organization
    -- before the `person` locks were acquired.
    IF EXISTS (
        SELECT 1
        FROM membership m
        WHERE m.person_id = ANY (target_people)
          AND NOT (m.tenant_id = ANY (locked_orgs))
    ) THEN
        RAISE EXCEPTION 'rollback refused: memberships changed while acquiring locks'
            USING ERRCODE = '55P03';
    END IF;

    SELECT count(*) INTO eligible_count
    FROM imported_person i
    JOIN person p ON p.id = i.person_id
    WHERE i.person_id = ANY (target_people)
      AND i.batch_id = p_batch_id
      AND i.last_batch_id = p_batch_id
      AND p.first_signed_in_at IS NULL
      AND p.status IN ('active', 'blocked')
      AND p.merged_into IS NULL
      AND p.security_epoch = 1
      AND i.written ->> 'epoch' = '1'
      AND NOT EXISTS (
          SELECT FROM person other WHERE other.merged_into = p.id
      )
      AND NOT EXISTS (
          SELECT FROM erasure_request e WHERE e.person_id = p.id
      )
      AND NOT EXISTS (
          SELECT FROM membership m
          WHERE m.person_id = p.id
            AND (
                m.status <> 'active'
                OR m.session_epoch <> 1
                OR m.version <> 1
                OR m.only_from_trusted
                OR m.recovery_pending_since IS NOT NULL
            )
      )
      AND NOT EXISTS (
          SELECT FROM role_assignment a
          JOIN membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
          WHERE m.person_id = p.id
            AND (
                a.granted_by IS NOT NULL
                OR a.expires_at IS NOT NULL
                OR a.revoked_at IS NOT NULL
            )
      );

    IF eligible_count <> expected_count THEN
        RAISE EXCEPTION 'rollback refused: one or more people are not eligible for batch rollback'
            USING ERRCODE = '23514';
    END IF;

    -- Protect the last permanent owner of every affected organization (matching `PERMANENT_OWNERS`
    -- in `store/memberships.rs` and `would_break_last_owner` in `store/import/rollback.rs`).
    IF EXISTS (
        SELECT 1
        FROM role_assignment removed_a
        JOIN membership removed_m
          ON removed_m.tenant_id = removed_a.tenant_id
         AND removed_m.id = removed_a.membership_id
        JOIN person removed_p ON removed_p.id = removed_m.person_id
        WHERE removed_m.person_id = ANY (target_people)
          AND removed_a.is_owner
          AND removed_a.revoked_at IS NULL
          AND removed_a.expires_at IS NULL
          AND removed_m.status = 'active'
          AND removed_p.status IN ('active', 'blocked', 'leaving')
          AND NOT EXISTS (
              SELECT 1
              FROM role_assignment kept_a
              JOIN membership kept_m
                ON kept_m.tenant_id = kept_a.tenant_id
               AND kept_m.id = kept_a.membership_id
              JOIN person kept_p ON kept_p.id = kept_m.person_id
              WHERE kept_a.tenant_id = removed_a.tenant_id
                AND kept_a.is_owner
                AND kept_a.revoked_at IS NULL
                AND kept_a.expires_at IS NULL
                AND kept_m.status = 'active'
                AND kept_m.person_id <> ALL (target_people)
                AND (
                    (removed_p.status = 'active' AND kept_p.status = 'active')
                    OR (
                        removed_p.status <> 'active'
                        AND kept_p.status IN ('active', 'blocked', 'leaving')
                    )
                )
          )
    ) THEN
        RAISE EXCEPTION 'rollback refused: would remove the last permanent owner of an organization'
            USING ERRCODE = '23514';
    END IF;

    DELETE FROM role_assignment a
    USING membership m
    WHERE a.tenant_id = m.tenant_id AND a.membership_id = m.id
      AND m.person_id = ANY (target_people);

    DELETE FROM membership WHERE person_id = ANY (target_people);

    DELETE FROM imported_person
    WHERE person_id = ANY (target_people) AND batch_id = p_batch_id;

    DELETE FROM person WHERE id = ANY (target_people);
    GET DIAGNOSTICS deleted_count = ROW_COUNT;

    IF deleted_count <> expected_count THEN
        RAISE EXCEPTION 'rollback refused: unexpected row count deleted'
            USING ERRCODE = '23514';
    END IF;

    RETURN deleted_count;
END;
$$;
REVOKE EXECUTE ON FUNCTION rollback_imported_people(UUID, UUID[]) FROM PUBLIC;

-- Widening `contact_use` and `contact_former` to admit `awaits_proof`; both constraints are
-- re-added immediately in the same transaction.
-- squawk-ignore ban-drop-constraint
ALTER TABLE contact DROP CONSTRAINT contact_use;
ALTER TABLE contact ADD CONSTRAINT contact_use
    CHECK (use IN ('sign_in', 'former', 'awaits_proof')) NOT VALID;

-- squawk-ignore ban-drop-constraint
ALTER TABLE contact DROP CONSTRAINT contact_former;
ALTER TABLE contact ADD CONSTRAINT contact_former
    CHECK (use <> 'former' OR verified_at IS NOT NULL) NOT VALID;

ALTER TABLE contact ADD CONSTRAINT contact_awaits
    CHECK (use <> 'awaits_proof' OR verified_at IS NULL) NOT VALID;
