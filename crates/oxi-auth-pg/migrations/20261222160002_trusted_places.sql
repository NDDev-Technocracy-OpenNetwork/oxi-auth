-- Trusted networks and revocable trusted computers of organizations.
SET LOCAL lock_timeout = '2s';

ALTER TABLE membership
    ADD COLUMN only_from_trusted BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE trusted_network (
    id UUID NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    cidr TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX trusted_network_active_cidr
    ON trusted_network (tenant_id, cidr) WHERE revoked_at IS NULL;

CREATE TABLE trusted_computer (
    id UUID NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT trusted_computer_token_unique UNIQUE (tenant_id, token_hash)
);
CREATE INDEX trusted_computer_active
    ON trusted_computer (tenant_id) WHERE revoked_at IS NULL;
