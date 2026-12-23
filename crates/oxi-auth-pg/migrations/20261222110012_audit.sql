-- Audit log, split by month. Append-only through rights.
SET LOCAL lock_timeout = '2s';

CREATE TABLE audit_log (
    id UUID NOT NULL,
    -- No foreign key: checking it would touch the row of the organization on every entry.
    tenant_id UUID NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    -- `auth.login_failed` of the module or `cases.opened` of the project.
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id UUID,
    -- For an agent, the person it acted for and by which delegation.
    on_behalf_of UUID,
    delegation_id UUID,
    session_id UUID,
    -- On what ground: an assignment, a personal addition, the ownership.
    permission TEXT,
    basis TEXT,
    basis_id UUID,
    -- Why not.
    reason TEXT,
    place_id UUID,
    -- A card or a case of the project.
    subject_kind TEXT,
    subject_id TEXT,
    -- The person it was done to.
    target_id UUID,
    details JSONB NOT NULL DEFAULT '{}'::JSONB,
    PRIMARY KEY (at, id),
    -- Words of fixed vocabularies. A text, an address, or a name does not fit in.
    CONSTRAINT audit_codes CHECK (
        action ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$' AND length(action) <= 100
        AND result ~ '^[a-z_]{1,32}$'
        AND actor_kind ~ '^[a-z_]{1,32}$'
        AND basis ~ '^[a-z_]{1,32}$'
        AND permission ~ '^[a-z0-9._:-]{1,100}$'
        AND reason ~ '^[a-z0-9._:-]{1,100}$'
    ),
    CONSTRAINT audit_agent CHECK (
        (actor_kind = 'agent') = (on_behalf_of IS NOT NULL)
        AND (on_behalf_of IS NULL) = (delegation_id IS NULL)
    ),
    CONSTRAINT audit_basis CHECK (
        (basis IS NULL) = (basis_id IS NULL) AND (basis IS NULL OR permission IS NOT NULL)
    ),
    CONSTRAINT audit_subject CHECK (
        (subject_kind IS NULL) = (subject_id IS NULL)
        AND subject_kind ~ '^[a-z0-9._-]{1,64}$'
        AND subject_id ~ '^[A-Za-z0-9._:-]{1,128}$'
    ),
    CONSTRAINT audit_details CHECK (
        jsonb_typeof(details) = 'object' AND octet_length(details::TEXT) <= 8192
    )
) PARTITION BY RANGE (at);

CREATE INDEX audit_of_tenant ON audit_log (tenant_id, at DESC, id DESC);
CREATE INDEX audit_of_place ON audit_log (tenant_id, place_id, at DESC)
WHERE place_id IS NOT NULL;
CREATE INDEX audit_of_placeless ON audit_log (tenant_id, at DESC, id DESC)
WHERE place_id IS NULL;
CREATE INDEX audit_of_action ON audit_log (tenant_id, action, at DESC, id DESC);
CREATE INDEX audit_of_subject ON audit_log (tenant_id, subject_kind, subject_id, at DESC)
WHERE subject_kind IS NOT NULL;
CREATE INDEX audit_of_actor ON audit_log (tenant_id, actor_id, at DESC)
WHERE actor_id IS NOT NULL;
CREATE INDEX audit_of_delegator ON audit_log (tenant_id, on_behalf_of, at DESC)
WHERE on_behalf_of IS NOT NULL;
CREATE INDEX audit_of_target ON audit_log (tenant_id, target_id, at DESC)
WHERE target_id IS NOT NULL;

-- Entries of a month nobody has prepared. Normally empty, otherwise the server says so.
CREATE TABLE audit_log_rest PARTITION OF audit_log DEFAULT;
ALTER TABLE audit_log_rest ENABLE ROW LEVEL SECURITY;

-- How long entries are kept. The migrator sets it; NULL keeps everything.
CREATE TABLE audit_policy (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE,
    keep_months BIGINT,
    CONSTRAINT audit_policy_row CHECK (only_row),
    CONSTRAINT audit_policy_term CHECK (keep_months BETWEEN 1 AND 1200)
);
INSERT INTO audit_policy (keep_months) VALUES (NULL);

-- Prepares this month and the next three, and drops months past the term. Runs with the rights of
-- the migrator, because a working role owns nothing. Safe to repeat and to run twice at once.
-- A new month waits for whoever reads `audit_log_rest`, for example a copy of the whole database. If
-- that takes too long, the call fails and the next one repeats it: three months are always ready.
--
-- It takes no arguments: what is deleted is decided by `audit_policy`, not by whoever calls. FROM
-- CURRENT is the path of the migration, the schema of the module and then pg_temp; the server checks
-- it at every start, so a temporary table of the caller never stands in for the log.
CREATE FUNCTION audit_rotate()
RETURNS TABLE (created BIGINT, dropped BIGINT, waiting BIGINT, strays BIGINT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path FROM CURRENT SET lock_timeout = '2s' SET timezone = 'UTC'
AS $$
DECLARE
    this_month CONSTANT TIMESTAMPTZ := date_trunc('month', now());
    month TIMESTAMPTZ;
    part TEXT;
    expired TEXT[];
    columns TEXT;
BEGIN
    created := 0; dropped := 0; waiting := 0;
    PERFORM pg_advisory_xact_lock(hashtextextended('oxi-auth.audit.' || current_schema(), 0));
    -- By name, so that a column of a later release moves along too.
    SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO columns
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid = 'audit_log'::regclass AND a.attnum > 0 AND NOT a.attisdropped;
    FOR i IN 0..3 LOOP
        month := this_month + make_interval(months => i);
        part := 'audit_log_' || to_char(month, 'YYYY_MM');
        CONTINUE WHEN to_regclass(quote_ident(current_schema()) || '.' || part) IS NOT NULL;
        EXECUTE format('CREATE TABLE %I (LIKE audit_log INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', part);
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
        -- Entries that came before the month was prepared move into it.
        EXECUTE format(
            'WITH moved AS (DELETE FROM audit_log_rest WHERE at >= %1$L AND at < %2$L RETURNING %3$s)
             INSERT INTO %4$I (%3$s) SELECT %3$s FROM moved',
            month, month + INTERVAL '1 month', columns, part);
        EXECUTE format('ALTER TABLE audit_log ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)',
            part, month, month + INTERVAL '1 month');
        created := created + 1;
    END LOOP;

    -- Nothing is older than a term that is NULL.
    SELECT COALESCE(array_agg(c.relname::TEXT ORDER BY c.relname), '{}') INTO expired
    FROM audit_policy p
    CROSS JOIN pg_catalog.pg_inherits i
    JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
    WHERE i.inhparent = 'audit_log'::regclass
      AND c.relname ~ '^audit_log_\d{4}_\d{2}$'
      AND to_date(right(c.relname, 7), 'YYYY_MM')
          < (this_month - make_interval(months => p.keep_months::INTEGER))::DATE;
    FOREACH part IN ARRAY expired LOOP
        -- While a long transaction holds the log the months wait for the next call, and what was
        -- prepared above stays. One wait is enough to know: a wait for every month would take
        -- longer than a query may, and undo everything.
        BEGIN
            EXECUTE format('ALTER TABLE audit_log DETACH PARTITION %I', part);
            EXECUTE format('DROP TABLE %I', part);
            dropped := dropped + 1;
        EXCEPTION WHEN lock_not_available THEN
            waiting := cardinality(expired) - dropped;
            EXIT;
        END;
    END LOOP;
    SELECT count(*) INTO strays FROM audit_log_rest;
    RETURN NEXT;
END
$$;
REVOKE EXECUTE ON FUNCTION audit_rotate() FROM PUBLIC;
SELECT created FROM audit_rotate();
