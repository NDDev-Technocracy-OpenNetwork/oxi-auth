-- Services: programs of an organization. Their keys come later, see `access_key`.
SET LOCAL lock_timeout = '2s';

CREATE TABLE service_client (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    -- The name in tokens. Chosen once.
    client_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    -- The APIs it may go to with a token, besides the module itself.
    audiences TEXT[] NOT NULL DEFAULT '{}',
    token_secs BIGINT NOT NULL DEFAULT 300,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT service_client_once UNIQUE (tenant_id, client_id),
    CONSTRAINT service_client_of_tenant UNIQUE (tenant_id, id),
    CONSTRAINT service_client_names CHECK (
        client_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$' AND length(name) BETWEEN 1 AND 100
    ),
    CONSTRAINT service_client_status CHECK (status IN ('active', 'disabled')),
    CONSTRAINT service_client_token CHECK (token_secs BETWEEN 1 AND 900),
    CONSTRAINT service_client_audiences CHECK (
        cardinality(audiences) <= 32 AND array_position(audiences, NULL) IS NULL
    )
);
