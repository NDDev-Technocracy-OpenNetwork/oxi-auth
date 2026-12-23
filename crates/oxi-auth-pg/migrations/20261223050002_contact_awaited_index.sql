-- no-transaction
-- oxi-auth:expand-contract contact.contact_awaited
-- One address waits for one person: a sign-in then has one password to check.
-- Runs outside a transaction as a single statement so PostgreSQL does not open an implicit
-- transaction block; `migrate.rs` already configures session-level `lock_timeout` before running
-- migrations.
-- squawk-ignore require-lock-timeout,ban-concurrent-index-creation-in-transaction
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS contact_awaited
    ON contact (kind, value_key) WHERE use = 'awaits_proof';
