#!/usr/bin/env bash
# Cargo's locked git dependency supplies the examples even before release assets exist.
set -euo pipefail

if [[ -z ${OXI_AUTH_FFI_DIR:-} ]]; then
  if [[ -n ${OXI_AUTH_FFI_RELEASE_ARCHIVE:-} ]]; then
    echo "Supply the matching OXI_AUTH_FFI_DIR with a verified platform archive" >&2
    exit 1
  fi
  # Check both the annotated tag object reviewed with git verify-tag and the locked checkout.
  tag=$(git ls-remote --exit-code --refs https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify.git refs/tags/v0.4.0)
  test "${tag%%[[:space:]]*}" = 11f8c2576ce8f5b0330b43fdae6689d526801eb8
  manifest=$(cargo metadata --locked --format-version 1 |
    jq -er '.packages[] | select(.name == "oxi-auth-verify-core") | .manifest_path')
  root=$(realpath "$(dirname "$manifest")/../..")
  test "$(git -C "$root" rev-parse HEAD)" = 81052fb75d640dfc609dbc2f922471e0db54fe8e
  test -f "$root/crates/auth-ffi/Cargo.toml"
  test -f "$root/scripts/stage-artifacts.sh"
  export OXI_AUTH_FFI_DIR="$root"
fi

if [[ ${1:-} == --source ]]; then
  printf '%s\n' "$OXI_AUTH_FFI_DIR"
  exit 0
fi
if grep -Fq -- '--check-tools' scripts/prepare-live-verifiers.sh; then
  bash scripts/prepare-live-verifiers.sh --check-tools
fi
unset OXI_AUTH_FFI_LANGS
export OXI_AUTH_FFI_REQUIRE_ALL=1
exec cargo test --locked -p oxi-auth-server --test live_verifiers -- --nocapture
