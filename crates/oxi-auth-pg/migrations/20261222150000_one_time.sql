-- Counts of attempts and everything that works once. Only the identity mode sees these tables.
--
-- They are ordinary tables: an unlogged one is empty after a crash, and a used code would work again.
-- Rows come and go like in a queue, so they are vacuumed after 2% of dead rows instead of 20%.
SET LOCAL lock_timeout = '2s';

-- `name` is a hash. `ends_at` is `infinity` for a count that never starts again by itself.
CREATE TABLE attempt_counts (
    name TEXT PRIMARY KEY,
    used BIGINT NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL
) WITH (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02);

CREATE INDEX attempt_counts_ends_at ON attempt_counts (ends_at);

CREATE TABLE one_time_values (
    kind TEXT NOT NULL,
    id_hash TEXT NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    person_id UUID REFERENCES person (id),
    payload JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (kind, id_hash)
) WITH (autovacuum_vacuum_scale_factor = 0.02);

CREATE INDEX one_time_values_expires_at ON one_time_values (expires_at);
CREATE INDEX one_time_values_person ON one_time_values (person_id);

CREATE TABLE one_time_codes (
    id_hash TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant_access (tenant_id),
    person_id UUID REFERENCES person (id),
    channel TEXT NOT NULL,
    purpose TEXT NOT NULL,
    claim JSONB,
    target_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    attempts_left BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
) WITH (autovacuum_vacuum_scale_factor = 0.02);

CREATE INDEX one_time_codes_expires_at ON one_time_codes (expires_at);
CREATE INDEX one_time_codes_person ON one_time_codes (person_id);

CREATE TABLE used_once (
    guard TEXT NOT NULL,
    digest TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (guard, digest)
) WITH (autovacuum_vacuum_scale_factor = 0.02);

CREATE INDEX used_once_expires_at ON used_once (expires_at);
