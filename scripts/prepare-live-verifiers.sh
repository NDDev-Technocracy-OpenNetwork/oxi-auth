#!/usr/bin/env bash
# Called once by live_verifiers.rs for a trusted oxi-auth-verify source tree.
# Keep build products out of the checkout and out of the service startup timeout.
set -euo pipefail

needs() {
  local tool missing=0
  for tool in "$@"; do
    if ! command -v "$tool" >/dev/null; then
      echo "Missing $tool for $lang" >&2
      missing=1
    fi
  done
  return "$missing"
}

check_tools() {
  local lang=$1
  case $lang in
    rust) needs cargo ;;
    go) needs go ;;
    python) needs uv ;;
    typescript) command -v bun >/dev/null || needs node ;;
    c23) needs make "${CC:-cc}" curl ;;
    cpp23) needs make "${CXX:-c++}" curl ;;
    r) needs make R Rscript curl ;;
    mojo) needs mojo curl ;;
    dart) needs make dart ;;
    *) echo "Unknown verifier language: $lang" >&2; exit 1 ;;
  esac
}

# Diagnose every missing runtime before CI fetches or builds the examples.
if [[ ${1:-} == --check-tools ]]; then
  failed=0
  for lang in rust c23 cpp23 r mojo dart go python typescript; do
    check_tools "$lang" || failed=1
  done
  exit "$failed"
fi

source_root=${1:?source tree}
out=${2:?empty work directory}
platform=$3
shift 3

PINNED_VERIFY_COMMIT="81052fb75d640dfc609dbc2f922471e0db54fe8e"

sha256_hash() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check --status "$@"
  else
    shasum -a 256 -c -s "$@"
  fi
}

verify_cached_rust_example() {
  local entry=$1
  [[ -x "$entry/example-rust" && -f "$entry/example-rust.sha256" ]] || return 1
  (
    cd "$entry" || exit 1
    sha256_check example-rust.sha256 || exit 1
    [[ "$(sed -E 's/^[0-9a-f]+[[:space:]]+\*?//' example-rust.sha256)" == "example-rust" ]]
  )
}

store_cached_rust_example() {
  local entry=$1 bin=$2 tmp_bin tmp_sum
  tmp_bin="$(mktemp "$entry/.example-rust.XXXXXX")"
  tmp_sum="$(mktemp "$entry/.example-rust.sha256.XXXXXX")"
  cp "$bin" "$tmp_bin"
  chmod +x "$tmp_bin"
  printf '%s  example-rust\n' "$(sha256_hash "$tmp_bin" | awk '{print $1}')" > "$tmp_sum"
  mv -f "$tmp_bin" "$entry/example-rust"
  mv -f "$tmp_sum" "$entry/example-rust.sha256"
}

verify_cached_dist() {
  local entry=$1
  [[ -d "$entry/dist" && -f "$entry/dist.sha256" ]] || return 1
  [[ -s "$entry/dist/lib/$library" && -e "$entry/dist/lib/$unversioned_library" ]] || return 1
  cmp -s include/oxi_auth_verify.h "$entry/dist/include/oxi_auth_verify.h" || return 1
  cmp -s bindings/cpp23/include/oxi_auth_verify.hpp "$entry/dist/include/oxi_auth_verify.hpp" || return 1
  cmp -s bindings/mojo/oxi_auth_verify.mojo "$entry/dist/mojo/oxi_auth_verify.mojo" || return 1
  (
    cd "$entry" || exit 1
    sha256_check dist.sha256 || exit 1
    local actual expected
    actual="$(find dist -type f | LC_ALL=C sort)"
    expected="$(sed -E 's/^[0-9a-f]+[[:space:]]+\*?//' dist.sha256)"
    [[ -n "$actual" && "$actual" == "$expected" ]]
  )
}

store_cached_dist() {
  local entry=$1 tmp_dir tmp_sum
  tmp_dir="$(mktemp -d "$entry/.dist.XXXXXX")"
  tmp_sum="$(mktemp "$entry/.dist.sha256.XXXXXX")"
  cp -a dist "$tmp_dir/dist"
  (
    cd "$tmp_dir" || exit 1
    find dist -type f | LC_ALL=C sort | while IFS= read -r file; do
      sha256_hash "$file"
    done > "$tmp_sum"
  )
  rm -rf "$entry/dist"
  mv "$tmp_dir/dist" "$entry/dist"
  mv -f "$tmp_sum" "$entry/dist.sha256"
  rm -rf "$tmp_dir"
}

mkdir -p "$out/bin" "$out/src"
tar -C "$source_root" --exclude=target --exclude=node_modules --exclude=.dart_tool \
  --exclude=.venv -cf - Cargo.toml Cargo.lock crates examples bindings include scripts |
  tar -C "$out/src" -xf -
cd "$out/src"
export CARGO_TARGET_DIR="$out/target"
case $(uname -s) in
  Linux)
    library=liboxi_auth_verify.so.1
    unversioned_library=liboxi_auth_verify.so
    ;;
  Darwin)
    library=liboxi_auth_verify.1.dylib
    unversioned_library=liboxi_auth_verify.dylib
    ;;
  *) echo "Unsupported platform for live services" >&2; exit 1 ;;
esac

cache_entry=""
if [[ -z $platform && -n ${OXI_AUTH_VERIFY_CACHE_DIR:-} ]]; then
  if git -C "$source_root" rev-parse HEAD >/dev/null 2>&1 &&
     [[ "$(git -C "$source_root" rev-parse HEAD)" == "$PINNED_VERIFY_COMMIT" ]] &&
     git -C "$source_root" diff --quiet HEAD; then
    mkdir -p "$OXI_AUTH_VERIFY_CACHE_DIR"
    cache_root="$(cd "$OXI_AUTH_VERIFY_CACHE_DIR" && pwd -P)"
    env_hash="$({ uname -s -m; rustc -Vv; } | sha256_hash | awk '{print $1}')"
    cache_key="${PINNED_VERIFY_COMMIT}-${env_hash:0:16}"
    cache_entry="${cache_root}/${cache_key}"
    mkdir -p "$cache_entry"
    find "$cache_root" -mindepth 1 -maxdepth 1 ! -name "$cache_key" -exec rm -rf {} +
  fi
fi

# An explicitly supplied platform archive must actually supply the native verifier.
if [[ -n $platform ]]; then
  test -s "$platform/lib/$library"
  cmp include/oxi_auth_verify.h "$platform/include/oxi_auth_verify.h"
  cmp bindings/cpp23/include/oxi_auth_verify.hpp "$platform/include/oxi_auth_verify.hpp"
  cmp bindings/mojo/oxi_auth_verify.mojo "$platform/mojo/oxi_auth_verify.mojo"
  ln -s "$platform" dist
fi

# Only exec launchers, so the PID observed by the harness belongs to the service.
launcher() {
  local path=$1
  shift
  { printf '#!/usr/bin/env bash\nexec'; printf ' %q' "$@"; printf '\n'; } > "$path"
  chmod +x "$path"
}

build_example() {
  local lang=$1 bin="$out/bin/example-$1"
  case $lang in
    rust)
      if [[ -n $cache_entry ]] && verify_cached_rust_example "$cache_entry"; then
        echo "prepare-live-verifiers: reusing verified cached example-rust ($PINNED_VERIFY_COMMIT)" >&2
        cp "$cache_entry/example-rust" "$bin"
      else
        cargo build --locked -p oxi-auth-verify-rust-example
        cp "$CARGO_TARGET_DIR/debug/oxi-auth-verify-rust-example" "$bin"
        if [[ -n $cache_entry ]]; then
          store_cached_rust_example "$cache_entry" "$bin"
        fi
      fi ;;
    go)
      (cd examples/go && go build -o "$bin" .) ;;
    python)
      export UV_PROJECT_ENVIRONMENT="$out/venv"
      # v0.4.0's example needs deferred annotations for Message[str, str].
      UV_PYTHON=3.14 uv sync --locked --no-dev --project bindings/python
      launcher "$bin" "$out/venv/bin/python" "$PWD/examples/python/protected_service.py" ;;
    typescript)
      local runtime=node
      if command -v bun >/dev/null; then runtime=bun; fi
      launcher "$bin" "$runtime" "$PWD/examples/typescript/protected_service.ts" ;;
    c23|cpp23)
      make -B -C "examples/$lang" all
      cp "examples/$lang/protected_service" "$bin" ;;
    r)
      make -C examples/r install
      launcher "$bin" env "R_LIBS=$PWD/target/r-example/lib" Rscript "$PWD/examples/r/protected_service.R" ;;
    mojo)
      mojo build -I dist/mojo examples/mojo/protected_service.mojo -o "$out/mojo"
      launcher "$bin" env "OXI_AUTH_VERIFY_LIB=$PWD/dist/lib/$library" "$out/mojo" ;;
    dart)
      make -C examples/dart packages
      launcher "$bin" env "OXI_AUTH_VERIFY_LIB=$PWD/dist/lib/$library" dart "$PWD/examples/dart/bin/protected_service.dart" ;;
  esac
}

native=()
jobs=()
for lang in "$@"; do
  [[ -d examples/$lang ]] || continue
  check_tools "$lang" || continue
  case $lang in
    c23|cpp23|r|mojo|dart) native+=("$lang") ;;
    *) build_example "$lang" & jobs+=("$!") ;;
  esac
done

if (( ${#native[@]} )); then
  if [[ -z $platform ]]; then
    if [[ -n $cache_entry ]] && verify_cached_dist "$cache_entry"; then
      echo "prepare-live-verifiers: reusing verified cached dist ($PINNED_VERIFY_COMMIT)" >&2
      cp -a "$cache_entry/dist" dist
    else
      cargo build --locked --release -p oxi-auth-ffi
      bash scripts/stage-artifacts.sh release dist
      if [[ -n $cache_entry ]]; then
        store_cached_dist "$cache_entry"
      fi
    fi
  fi
  for lang in "${native[@]}"; do
    build_example "$lang" & jobs+=("$!")
  done
fi
failed=0
for pid in "${jobs[@]}"; do
  wait "$pid" || failed=1
done
exit "$failed"
