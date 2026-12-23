# Oxi Auth project map

[Oxi Auth 1.0.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/releases/tag/v1.0.0) ships the standalone server for Linux x86_64 with glibc and a separate React archive. The seven Rust libraries come from the signed Git tag. The [verifier](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0) has its own release cycle. See the [compatibility policy](versioning.md).

## Where things live

| Area | Code and instructions |
| --- | --- |
| Standalone service, migrations and operator commands | [Server](../apps/oxi-auth-server/src), [operations](operations.md) |
| Embedded sign-in, browser sessions and rights | [Axum](../crates/oxi-auth-axum/src), [core rules](../crates/oxi-auth-core/src), [Pedal example](../examples/host/pedal) |
| PostgreSQL, tenant isolation and optional attempt counters | [Store](../crates/oxi-auth-pg/src), [migrations](../crates/oxi-auth-pg/migrations), [RLS](../crates/oxi-auth-rls), [Valkey](../crates/oxi-auth-valkey) |
| Keys, password checks and mail | [Providers](../crates/oxi-auth-providers), [production filter](connect.md#4-create-the-organization-and-its-places) |
| Erasure recovery and older accounts | [Journal](../crates/oxi-auth-journal), [import and rollback](import.md) |
| Browser client and other services | [React](../packages/oxi-auth-react), [nine-language checks](live-harness.md) |
| Diagnostics | [Refusals](refusals.md), [events](events.md), [security reporting](../SECURITY.md) |

## Deploy and sign in

1. Choose the [embedded path](connect.md) or the [server archive](../README.md#stable-release). Verify the release before installation. Keep the previous executable or application image, dependency lockfile, configuration and restorable database backup.
2. Provision the database roles, issuer, audience, deployment realm, key file, verified production password filter and mail delivery outside the checkout. Keep staff and customer installations separate. The small filter in the test directory is for isolated tests only.
3. For the standalone server, follow [operations, section 1](operations.md) to run `doctor` and `migrate` with the appropriate roles. Use `bootstrap` only to create the first organization and owner on a new installation. Start the runtime with its restricted database credentials. Require a successful `GET /readyz` before routing traffic.
4. Follow the [first owner flow](connect.md#sign-in-as-the-first-owner) with the configured route prefix. Verify the second factor and the result of `/v1/auth/me`. Exercise one permitted action, one refusal and logout. [Local operator access](operator-role.md) is separate and disabled by default.
5. For [six embedded sites](connect.md#one-sign-in-for-six-places), check each target permission, one-time redemption and a logout that closes every handle. The host owns the site directory, browser routes and shared refresh lock.

## Roll back or recover

For a bad deployment, stop new traffic to the affected version. Disable new site switches before rolling back to a host without that integration. Discard destination handles. Restore the previous compatible binary or application image with its matching configuration and keys. Keep the database on the compatible schema. Follow the [upgrade procedure](connect.md#11-upgrade-and-roll-back) and repeat the readiness, sign-in and denial checks.

For data loss, keep traffic off and restore the database in isolation. Follow [operations, section 3](operations.md) for PostgreSQL and the external erasure journal. Pause journal cleanup, verify the chain and replay erasures before reopening. Stop if an anchor or signature cannot be verified. Rotate the signing and refresh keys as documented, then check that old sessions fail. Keep backups and key material outside Git.
