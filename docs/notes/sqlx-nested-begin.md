# `sqlx`: a failed nested `begin()` ends the outer transaction

`db::Nested` in `crates/oxi-auth-pg/src/db.rs` works around this bug. It is known upstream as [transact-rs/sqlx#4445](https://github.com/transact-rs/sqlx/issues/4445). An earlier fix, #4446, was closed by its author.

**What happens.** `begin()` on an open transaction is cancelled or refused. The outer transaction is rolled back with it, and nobody tells the caller: later statements run outside of any transaction, and `commit()` returns `Ok` without sending anything.

**Why.** `Transaction::begin` sets `open: true` before it calls the driver, so its drop guard also runs for a `begin()` that did not succeed. The guard ends the innermost open level, and that is the transaction of the caller.

Checked with PostgreSQL 19.0, MySQL 8.4.13, and the bundled SQLite:

| `sqlx` | nested `begin()` is cancelled | `begin_with("BEGIN")` inside a transaction, no cancellation |
|---|---|---|
| 0.7.3, 0.8.3 | works | no such function |
| 0.8.5, 0.8.6 | broken with PostgreSQL only | works |
| 0.9.0, 0.9.1, main branch at `b509740f` | broken with all three | broken with all three |

**What we do.** `Nested` calls the transaction manager of `sqlx-core` itself and creates its guard only once the savepoint exists. We never use `begin_with` inside a transaction.

**What stays.** Cancelling a nested `commit()` is a separate bug, [#4530](https://github.com/transact-rs/sqlx/issues/4530). `AuthDb::in_tenant` describes the one case in which it reaches a project. And when the outer transaction has already failed, PostgreSQL refuses the savepoint, but `sqlx` still sends `ROLLBACK TO SAVEPOINT`. If a dropped call has left a savepoint of the same name, the failed transaction becomes usable again.

**When to remove it.** The test `sqlx_still_rolls_back_twice` fails once a release of `sqlx` is fixed. Then use `Transaction::begin` again and drop the dependency on `sqlx-core`.

**Our fix** for the main branch is in [`sqlx-nested-begin.patch`](sqlx-nested-begin.patch), with tests for all three databases.
