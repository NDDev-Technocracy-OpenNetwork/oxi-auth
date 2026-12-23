-- Agents, work handed to them, receipts for its results, and events for the project.
SET LOCAL lock_timeout = '2s';

CREATE TABLE agent (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    -- Names and orders the events "agent disabled".
    times_disabled BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT agent_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT agent_status CHECK (status IN ('active', 'disabled')),
    CONSTRAINT agent_name CHECK (length(name) BETWEEN 1 AND 100)
);

-- One row per subject: its head and its lock. It is never deleted: generations would start again.
CREATE TABLE delegation_subject (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    place_id UUID NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    last_generation BIGINT NOT NULL DEFAULT 0,
    active_delegation_id UUID,
    active_membership_id UUID,
    active_agent_id UUID,
    accepted_number BIGINT,
    accepted_state BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT subject_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT subject_once UNIQUE (tenant_id, place_id, kind, key),
    CONSTRAINT subject_kind CHECK (kind ~ '^[a-z0-9._-]{1,64}$'),
    CONSTRAINT subject_key CHECK (key ~ '^[A-Za-z0-9._:-]{1,128}$'),
    CONSTRAINT subject_generation CHECK (last_generation >= 0),
    CONSTRAINT subject_active CHECK (num_nonnulls(active_delegation_id, active_membership_id, active_agent_id) IN (0, 3)),
    CONSTRAINT subject_accepted CHECK ((accepted_number IS NULL) = (accepted_state IS NULL)),
    CONSTRAINT subject_place FOREIGN KEY (tenant_id, place_id) REFERENCES place (tenant_id, id)
);
CREATE INDEX subject_of_delegator ON delegation_subject (tenant_id, active_membership_id) WHERE active_delegation_id IS NOT NULL;
CREATE INDEX subject_of_agent ON delegation_subject (tenant_id, active_agent_id) WHERE active_delegation_id IS NOT NULL;
CREATE INDEX subject_at_place ON delegation_subject (tenant_id, place_id) WHERE active_delegation_id IS NOT NULL;

-- A ledger. The person behind it is the person of the membership, also after a merge.
CREATE TABLE delegation (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    subject_id UUID NOT NULL,
    generation BIGINT NOT NULL,
    delegator_membership_id UUID NOT NULL,
    agent_id UUID NOT NULL,
    permissions TEXT[] NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    starts_number BIGINT,
    starts_state BYTEA,
    CONSTRAINT delegation_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT delegation_generation UNIQUE (subject_id, generation),
    -- The key of the head: it names exactly this delegation with its person and agent.
    CONSTRAINT delegation_head UNIQUE (subject_id, generation, id, delegator_membership_id, agent_id),
    CONSTRAINT delegation_first CHECK (generation >= 1),
    CONSTRAINT delegation_term CHECK (expires_at > issued_at),
    CONSTRAINT delegation_permissions CHECK (cardinality(permissions) BETWEEN 1 AND 512 AND array_position(permissions, NULL) IS NULL),
    CONSTRAINT delegation_start CHECK ((starts_number IS NULL) = (starts_state IS NULL)),
    CONSTRAINT delegation_subject_row FOREIGN KEY (tenant_id, subject_id) REFERENCES delegation_subject (tenant_id, id),
    CONSTRAINT delegation_delegator FOREIGN KEY (tenant_id, delegator_membership_id) REFERENCES membership (tenant_id, id),
    CONSTRAINT delegation_agent FOREIGN KEY (tenant_id, agent_id) REFERENCES agent (tenant_id, id)
);

-- A ledger too: what has ended cannot be made to work again, not even by a mistake in the code.
CREATE TABLE delegation_end (
    delegation_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    ended_at TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL,
    replaced_by UUID,
    CONSTRAINT end_reason CHECK (reason ~ '^[a-z_]{1,64}$'),
    CONSTRAINT end_replaced CHECK ((reason = 'replaced') = (replaced_by IS NOT NULL)),
    CONSTRAINT end_delegation FOREIGN KEY (tenant_id, delegation_id) REFERENCES delegation (tenant_id, id),
    CONSTRAINT end_next FOREIGN KEY (tenant_id, replaced_by) REFERENCES delegation (tenant_id, id)
);

-- The chain of accepted states. The keys make a gap, a fork and a second first receipt impossible.
CREATE TABLE subject_receipt (
    subject_id UUID NOT NULL,
    number BIGINT NOT NULL,
    tenant_id UUID NOT NULL,
    command BYTEA NOT NULL,
    parent_number BIGINT,
    parent_state BYTEA,
    result BYTEA NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id UUID,
    delegation_id UUID,
    -- The person the agent acted for at that moment.
    on_behalf_of UUID,
    accepted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (subject_id, number),
    CONSTRAINT receipt_state UNIQUE (subject_id, number, result),
    CONSTRAINT receipt_command UNIQUE (subject_id, command),
    CONSTRAINT receipt_keys CHECK (octet_length(command) = 32 AND octet_length(result) = 32),
    CONSTRAINT receipt_parent CHECK (
        CASE WHEN number = 1 THEN parent_number IS NULL AND parent_state IS NULL
             ELSE parent_number IS NOT NULL AND parent_state IS NOT NULL AND parent_number = number - 1 END
    ),
    CONSTRAINT receipt_actor CHECK (
        (actor_kind = 'agent') = (delegation_id IS NOT NULL AND on_behalf_of IS NOT NULL)
        AND (delegation_id IS NULL) = (on_behalf_of IS NULL)
        AND (actor_kind = 'system') = (actor_id IS NULL)
    ),
    CONSTRAINT receipt_subject FOREIGN KEY (tenant_id, subject_id) REFERENCES delegation_subject (tenant_id, id),
    CONSTRAINT receipt_follows FOREIGN KEY (subject_id, parent_number, parent_state) REFERENCES subject_receipt (subject_id, number, result),
    CONSTRAINT receipt_delegation FOREIGN KEY (tenant_id, delegation_id) REFERENCES delegation (tenant_id, id)
);

ALTER TABLE delegation_subject
    ADD CONSTRAINT subject_head FOREIGN KEY (id, last_generation, active_delegation_id, active_membership_id, active_agent_id)
        REFERENCES delegation (subject_id, generation, id, delegator_membership_id, agent_id),
    ADD CONSTRAINT subject_last_state FOREIGN KEY (id, accepted_number, accepted_state)
        REFERENCES subject_receipt (subject_id, number, result);
ALTER TABLE delegation
    ADD CONSTRAINT delegation_starts FOREIGN KEY (subject_id, starts_number, starts_state)
        REFERENCES subject_receipt (subject_id, number, result);

-- What the project is told. Written with the change itself.
CREATE TABLE event_outbox (
    position BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id UUID NOT NULL UNIQUE,
    tenant_id UUID,
    event TEXT NOT NULL,
    body JSONB NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ
);
CREATE INDEX outbox_waiting ON event_outbox (position) WHERE delivered_at IS NULL;
CREATE INDEX outbox_delivered ON event_outbox (delivered_at) WHERE delivered_at IS NOT NULL;

-- Which copy of the server delivers events now. It renews its term, and another one takes over when
-- the term is over.
CREATE TABLE event_courier (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE,
    holder UUID NOT NULL,
    held_until TIMESTAMPTZ NOT NULL,
    CONSTRAINT event_courier_row CHECK (only_row)
);
