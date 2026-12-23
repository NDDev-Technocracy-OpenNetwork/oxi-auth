-- PINs that unlock a screen, one per person.
SET LOCAL lock_timeout = '2s';

CREATE TABLE screen_pin (
    person_id UUID PRIMARY KEY REFERENCES person (id),
    -- NULL after a removal. The row stays, so that a version never comes back.
    hash TEXT,
    version BIGINT NOT NULL DEFAULT 1,
    changed_at TIMESTAMPTZ NOT NULL
);
