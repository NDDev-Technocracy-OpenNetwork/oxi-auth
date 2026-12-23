-- Records of one person that were joined, with everything needed to separate them again.
SET LOCAL lock_timeout = '2s';

-- One row per merge, and it stays for as long as the two people do. `record` is written and read as
-- a whole by the module and carries the number of its format; the columns only find it.
CREATE TABLE person_merge (
    id UUID PRIMARY KEY,
    -- Orders the merges of one person. Two merges of different people may share a number.
    number BIGINT NOT NULL,
    kept_id UUID NOT NULL REFERENCES person (id),
    gone_id UUID NOT NULL REFERENCES person (id),
    merged_at TIMESTAMPTZ NOT NULL,
    -- The first moment it can no longer be undone.
    undo_until TIMESTAMPTZ NOT NULL,
    undone_at TIMESTAMPTZ,
    record JSONB NOT NULL,
    CONSTRAINT merge_of_two CHECK (kept_id <> gone_id),
    CONSTRAINT merge_order CHECK (number >= 1),
    CONSTRAINT merge_record CHECK (jsonb_typeof(record) = 'object')
);
CREATE INDEX merge_into ON person_merge (kept_id);
CREATE INDEX merge_from ON person_merge (gone_id);
-- A record is joined into one other at a time.
CREATE UNIQUE INDEX merge_from_once ON person_merge (gone_id) WHERE undone_at IS NULL;
CREATE INDEX merge_number ON person_merge (number);
