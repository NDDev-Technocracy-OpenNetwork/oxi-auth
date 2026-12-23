-- Keys of agents, services and Operator.
SET LOCAL lock_timeout = '2s';

-- A key of an agent or a service. The row never changes but for its last use: when a key ends is
-- said by rows of `access_key_end`, which are only added. So nothing revives a revoked key.
CREATE TABLE access_key (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    agent_id UUID,
    service_client_id UUID,
    -- The visible beginning. Finds the row.
    code TEXT NOT NULL,
    -- Of the whole text, with the purpose in it. Hidden from the tenant mode.
    digest BYTEA NOT NULL,
    issued_by UUID,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    CONSTRAINT key_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT key_code UNIQUE (code),
    CONSTRAINT key_form CHECK (code ~ '^[0-9a-z]{16}$' AND octet_length(digest) = 32),
    CONSTRAINT key_term CHECK (expires_at > created_at),
    CONSTRAINT key_holder CHECK (num_nonnulls(agent_id, service_client_id) = 1),
    CONSTRAINT key_agent FOREIGN KEY (tenant_id, agent_id) REFERENCES agent (tenant_id, id),
    CONSTRAINT key_service FOREIGN KEY (tenant_id, service_client_id) REFERENCES service_client (tenant_id, id),
    CONSTRAINT key_author FOREIGN KEY (tenant_id, issued_by) REFERENCES membership (tenant_id, id)
);
CREATE INDEX key_of_agent ON access_key (tenant_id, agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX key_of_service ON access_key (tenant_id, service_client_id) WHERE service_client_id IS NOT NULL;

CREATE TABLE access_key_end (
    key_id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    works_until TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (key_id, reason, works_until),
    CONSTRAINT key_end_reason CHECK (reason IN ('replaced', 'revoked')),
    CONSTRAINT key_end_key FOREIGN KEY (tenant_id, key_id) REFERENCES access_key (tenant_id, id)
);

-- Keys of Operator, for the whole project. Tables of their own, closed to the tenant mode for good:
-- no organization reads or makes such a key, whatever the code does.
CREATE TABLE operator_key (
    id UUID PRIMARY KEY,
    code TEXT NOT NULL,
    digest BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    CONSTRAINT operator_key_code UNIQUE (code),
    CONSTRAINT operator_key_form CHECK (code ~ '^[0-9a-z]{16}$' AND octet_length(digest) = 32),
    CONSTRAINT operator_key_term CHECK (expires_at > created_at)
);

CREATE TABLE operator_key_end (
    key_id UUID NOT NULL REFERENCES operator_key (id),
    works_until TIMESTAMPTZ NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (key_id, reason, works_until),
    CONSTRAINT operator_key_end_reason CHECK (reason IN ('replaced', 'revoked'))
);
