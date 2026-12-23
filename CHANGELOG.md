# Changelog

## 1.0.0

The first stable release covers seven Rust libraries, the standalone server and the headless React client. It establishes the [1.x compatibility policy](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/blob/v1.0.0/docs/versioning.md).

### Install

- The ready-to-run server archive targets Linux x86_64 with glibc and is built on Ubuntu 24.04. Other server platforms have not been verified for this release. To build from the signed tag on the tested platform, run `cargo build --release --locked -p oxi-auth-server`.
- Use the signed Git tag `v1.0.0` for the seven Rust libraries. Start with the [embedding guide](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/blob/v1.0.0/docs/connect.md).
- The separate `oxi-auth-react-v1.0.0.tgz` contains JavaScript and TypeScript declarations. Install it from the downloaded file in a React 19 project with `bun add ./oxi-auth-react-v1.0.0.tgz`.
- Verify the downloaded files against `SHA256SUMS` and check each file's provenance with `gh attestation verify FILE --repo NDDev-Technocracy-OpenNetwork/oxi-auth --source-ref refs/tags/v1.0.0`.
- [Oxi Auth Verify v0.4.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0) remains the reference verifier for all nine languages. It has an independent version and platform matrix.

### Included

- Separate staff and customer authentication, password and email sign-in, passkeys, TOTP, recovery and live session revocation.
- Place-scoped roles, a local operator socket disabled by default, and a six-place example of one browser login with single-use site switches. The host application must integrate the switch and retain a single server-side login.
- Independent email delivery limits per place with shared limits for unanswered mail, the person and the address. Wrong codes still exhaust the original attempt budget.
- PostgreSQL storage, optional Valkey counters, a separate erasure journal, import and rollback tools, and a local breached-password check. Supply your own verified production filter separately.

### Upgrading from development builds

The snapshots `f33a9a3b` and `a13b6403` use the same migration set as this release. Back up the database and keys, run the normal migration check and keep the previous binary for rollback. Complete or restart unfinished email sign-ins from the older snapshot. Enable site switching only after every serving replica supports it. Disable switching and discard destination handles before rolling back. Keep the original login and its refresh state on its original site.
