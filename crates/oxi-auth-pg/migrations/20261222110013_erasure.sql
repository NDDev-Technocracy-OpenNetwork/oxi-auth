-- Step-by-step personal data erasure, known steps, post-restore recovery, and permanent
-- person tombstones. Closed completely to the tenant role; contains no fingerprint/pseudonym
-- derived from person_id.
SET LOCAL lock_timeout = '2s';

-- Mark identifying this database instance; a different mark after a restore forces replay.
CREATE TABLE erasure_base (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE,
    mark UUID NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT erasure_base_row CHECK (only_row)
);
INSERT INTO erasure_base (mark) VALUES (uuidv7());

-- Steps registered by this and neighbouring releases. A step is never removed without marking it
-- retired so an older version running alongside knows what it does not have code for.
CREATE TABLE erasure_step (
    name TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ,
    CONSTRAINT erasure_step_name CHECK (name ~ '^[a-z][a-z0-9_-]{0,63}$'),
    CONSTRAINT erasure_step_owner CHECK (owner IN ('project', 'module')),
    CONSTRAINT erasure_step_retired CHECK (retired = (retired_at IS NOT NULL))
);

-- One row per restore recovery. While an open recovery exists, readiness stays closed (503).
CREATE TABLE erasure_recovery (
    id UUID PRIMARY KEY,
    copy_made_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    access_closed BOOLEAN NOT NULL DEFAULT FALSE,
    signing_keys_replaced BOOLEAN NOT NULL DEFAULT FALSE,
    waiting_restarted BOOLEAN NOT NULL DEFAULT FALSE,
    cursor TEXT,
    journal_read BOOLEAN NOT NULL DEFAULT FALSE,
    stop JSONB,
    finished_at TIMESTAMPTZ,
    CONSTRAINT erasure_recovery_done CHECK (
        finished_at IS NULL
        OR (access_closed AND signing_keys_replaced AND waiting_restarted
            AND journal_read AND stop IS NULL)
    )
);
CREATE UNIQUE INDEX erasure_recovery_one_open
    ON erasure_recovery ((finished_at IS NULL)) WHERE finished_at IS NULL;

-- One row per erasure request. No foreign key to `person`: replay must store journal lines for
-- people who were created and erased after the restored backup was taken.
CREATE TABLE erasure_request (
    id UUID PRIMARY KEY,
    person_id UUID NOT NULL,
    asked_at TIMESTAMPTZ NOT NULL,
    -- NULL represents Grace::None; non-negative microseconds represent Grace::Lasts.
    grace_micros BIGINT,
    due_by TIMESTAMPTZ,
    was_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    stage TEXT NOT NULL,
    -- Return deadline while stage = 'waiting'; also read by `hold_people`.
    until TIMESTAMPTZ,
    restart_recovery_id UUID REFERENCES erasure_recovery (id),
    restart_holds_confirmed BOOLEAN,
    -- Canonical JSON from `JournalLine::to_json()`, persisted before `Eraser::send`.
    journal_line TEXT,
    receipt_digest TEXT,
    receipt_stored_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    covered_by UUID,
    CONSTRAINT erasure_request_stage CHECK (
        stage IN ('waiting', 'sending', 'erasing', 'erased', 'given_back', 'covered')
    ),
    CONSTRAINT erasure_request_grace CHECK (grace_micros IS NULL OR grace_micros >= 0),
    CONSTRAINT erasure_request_waiting CHECK ((stage = 'waiting') = (until IS NOT NULL)),
    CONSTRAINT erasure_request_restart CHECK (
        (restart_recovery_id IS NULL) = (restart_holds_confirmed IS NULL)
        AND (restart_recovery_id IS NULL OR stage = 'waiting')
    ),
    CONSTRAINT erasure_request_line CHECK (
        CASE
            WHEN stage IN ('sending', 'erasing', 'erased') THEN journal_line IS NOT NULL
            WHEN stage = 'covered' THEN TRUE
            ELSE journal_line IS NULL
        END
    ),
    CONSTRAINT erasure_request_receipt CHECK (
        (stage IN ('erasing', 'erased'))
        = (receipt_digest IS NOT NULL AND receipt_stored_at IS NOT NULL)
    ),
    CONSTRAINT erasure_request_finished CHECK (
        (stage IN ('erased', 'given_back')) = (finished_at IS NOT NULL)
    ),
    CONSTRAINT erasure_request_covered CHECK (
        (stage = 'covered') = (covered_by IS NOT NULL) AND covered_by IS DISTINCT FROM id
    )
);
CREATE UNIQUE INDEX erasure_request_one_open
    ON erasure_request (person_id) WHERE stage IN ('waiting', 'sending');
CREATE INDEX erasure_request_waiting_until
    ON erasure_request (person_id) INCLUDE (until) WHERE stage = 'waiting';
CREATE INDEX erasure_request_person ON erasure_request (person_id);
CREATE INDEX erasure_request_active
    ON erasure_request (stage) WHERE stage IN ('waiting', 'sending', 'erasing');
CREATE INDEX erasure_request_restart_recovery
    ON erasure_request (restart_recovery_id) WHERE restart_recovery_id IS NOT NULL;

-- Legal or administrative holds placed before the point of no return.
CREATE TABLE erasure_hold (
    id UUID PRIMARY KEY,
    erasure_id UUID NOT NULL REFERENCES erasure_request (id),
    reason TEXT NOT NULL,
    review_at TIMESTAMPTZ NOT NULL,
    placed_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT erasure_hold_reason CHECK (reason ~ '^[a-z][a-z0-9_-]{0,63}$')
);
CREATE INDEX erasure_hold_of_erasure ON erasure_hold (erasure_id);

-- Active step-execution round of an acknowledged erasure (`StepBook`).
CREATE TABLE erasure_book (
    erasure_id UUID PRIMARY KEY REFERENCES erasure_request (id),
    round_id UUID NOT NULL,
    people UUID[] NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT erasure_book_people CHECK (
        cardinality(people) >= 1 AND array_position(people, NULL) IS NULL
    )
);
CREATE INDEX erasure_book_by_round ON erasure_book (round_id);

-- One row per step in a round (`StepRow`), persisted before `Eraser::run`.
CREATE TABLE erasure_step_run (
    erasure_id UUID NOT NULL REFERENCES erasure_request (id),
    round_id UUID NOT NULL,
    step_name TEXT NOT NULL REFERENCES erasure_step (name),
    state TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    reason TEXT,
    attempt BIGINT NOT NULL,
    failures BIGINT NOT NULL DEFAULT 0,
    answered BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (erasure_id, round_id, step_name),
    CONSTRAINT erasure_step_run_state CHECK (
        state IN ('running', 'done', 'waiting', 'held', 'failed')
    ),
    CONSTRAINT erasure_step_run_reason CHECK (
        (state IN ('held', 'failed')) = (reason IS NOT NULL)
        AND (reason IS NULL OR reason ~ '^[a-z][a-z0-9_-]{0,63}$')
    ),
    CONSTRAINT erasure_step_run_counts CHECK (attempt >= 1 AND failures >= 0)
);
CREATE INDEX erasure_step_run_by_step ON erasure_step_run (step_name);

-- Permanent append-only tombstones of every person number from `StepBook::people`.
-- Keeps erased numbers forever so neither an import nor an old message can recreate them.
CREATE TABLE erasure_person (
    person_id UUID PRIMARY KEY,
    erasure_id UUID NOT NULL REFERENCES erasure_request (id),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX erasure_person_by_erasure ON erasure_person (erasure_id);

CREATE TRIGGER erasure_person_immutable
    BEFORE UPDATE OR DELETE ON erasure_person
    FOR EACH ROW EXECUTE FUNCTION oxi_auth_forbid_append_only_mutation();

-- Refuse creating a person whose id was already erased, even after a restore from an older copy.
CREATE FUNCTION oxi_auth_forbid_recreating_erased_person()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path FROM CURRENT
AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_person WHERE person_id = NEW.id) THEN
        RAISE EXCEPTION 'person % was erased and cannot be created again', NEW.id
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE EXECUTE ON FUNCTION oxi_auth_forbid_recreating_erased_person() FROM PUBLIC;

CREATE TRIGGER person_forbid_erased_id
    BEFORE INSERT ON person
    FOR EACH ROW EXECUTE FUNCTION oxi_auth_forbid_recreating_erased_person();
