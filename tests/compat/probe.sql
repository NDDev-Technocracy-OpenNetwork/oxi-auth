-- What an ordinary next release does: a new table, and new columns on tables the old one uses.
SET LOCAL lock_timeout = '2s';

CREATE TABLE compat_probe (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access(tenant_id) ON DELETE RESTRICT
);

ALTER TABLE place ADD COLUMN compat_note TEXT;
ALTER TABLE membership ADD COLUMN compat_visits BIGINT NOT NULL DEFAULT 0;
