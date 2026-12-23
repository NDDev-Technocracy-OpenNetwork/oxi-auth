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

mkdir -p "$out/bin" "$out/src"
tar -C "$source_root" --exclude=target --exclude=node_modules --exclude=.dart_tool \
  --exclude=.venv -cf - Cargo.toml Cargo.lock crates examples bindings include scripts |
  tar -C "$out/src" -xf -
cd "$out/src"
export CARGO_TARGET_DIR="$out/target"
case $(uname -s) in
  Linux) library=liboxi_auth_verify.so.1 ;;
  Darwin) library=liboxi_auth_verify.1.dylib ;;
  *) echo "Unsupported platform for live services" >&2; exit 1 ;;
esac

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
      cargo build --locked -p oxi-auth-verify-rust-example
      cp "$CARGO_TARGET_DIR/debug/oxi-auth-verify-rust-example" "$bin" ;;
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
    cargo build --locked --release -p oxi-auth-ffi
    bash scripts/stage-artifacts.sh release dist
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
