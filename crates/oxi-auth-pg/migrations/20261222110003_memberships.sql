-- People at organizations.
SET LOCAL lock_timeout = '2s';

CREATE TABLE membership (
    id UUID NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    person_id UUID NOT NULL REFERENCES person (id),
    status TEXT NOT NULL DEFAULT 'active',
    -- As in `person`.
    status_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Rights changed.
    version BIGINT NOT NULL DEFAULT 1,
    -- Signed out of this organization.
    session_epoch BIGINT NOT NULL DEFAULT 1,
    requires_second_factor BOOLEAN NOT NULL DEFAULT FALSE,
    -- The person has set a new password, and nobody here has confirmed yet that it was them.
    recovery_pending_since TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    -- Always looked up inside its organization: a key of `id` alone would let a page of members
    -- be read through everybody else.
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT membership_once UNIQUE (tenant_id, person_id),
    CONSTRAINT membership_person UNIQUE (tenant_id, id, person_id),
    CONSTRAINT membership_status CHECK (status IN ('active', 'suspended', 'ended')),
    CONSTRAINT membership_end CHECK ((status = 'ended') = (ended_at IS NOT NULL))
);
CREATE INDEX membership_of_person ON membership (person_id);
