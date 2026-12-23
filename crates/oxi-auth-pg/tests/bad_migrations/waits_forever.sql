-- Must be refused by `just check-migrations`: without a lock timeout it waits behind a long
-- transaction, and every query to the table waits behind it.
ALTER TABLE person ADD COLUMN nickname TEXT;
