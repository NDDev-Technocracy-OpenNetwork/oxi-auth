-- Must be refused by `just check-migrations`: the neighbouring release still reads the column, and
-- the index blocks every write while it is built.
SET LOCAL lock_timeout = '2s';
ALTER TABLE membership DROP COLUMN requires_second_factor;
CREATE INDEX person_name ON person (display_name);
