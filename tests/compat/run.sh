#!/usr/bin/env bash
# Build the previous and the current release and let them share one database.
#
# The previous release is the newest release tag before this commit, so nobody edits a version here.
# Before the first public tag, run the pair with a probe migration.
set -euo pipefail
cd "$(dirname "$0")/../.."

# A directory of its own outside `$PWD/target`: `cargo` tells the two sources apart only by the age
# of their files, and keeping compat build artifacts out of `$PWD/target` avoids bloating CI caches.
target="${OXI_AUTH_COMPAT_TARGET_DIR:-${RUNNER_TEMP:-/tmp}/oxi-auth-compat-target}"
mkdir -p "$target"
work="$(mktemp -d "$target/pair.XXXXXX")"
trap 'rm -rf "$work"' EXIT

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

verify_cached_old() {
    local dir="$1"
    [[ -f "$dir/SHA256SUMS" && -x "$dir/oxi-auth-server" && -f "$dir/breached.bin" && -d "$dir/migrations" ]] || return 1
    (
        cd "$dir" || exit 1
        sha256_check SHA256SUMS || exit 1
        local actual expected
        actual="$(find oxi-auth-server breached.bin migrations -type f | LC_ALL=C sort)"
        expected="$(sed -E 's/^[0-9a-f]+[[:space:]]+\*?//' SHA256SUMS)"
        [[ -n "$actual" && "$actual" == "$expected" ]]
    )
}

store_cached_old() {
    local cache_root="$1" cache_key="$2" src="$3"
    local cache_entry="${cache_root}/${cache_key}" stage
    mkdir -p "$cache_root"
    stage="$(mktemp -d "${cache_root}/.stage.XXXXXX")"
    cp "$src/oxi-auth-server" "$stage/"
    cp "$src/breached.bin" "$stage/"
    cp -r "$src/migrations" "$stage/migrations"
    (
        cd "$stage" || exit 1
        find oxi-auth-server breached.bin migrations -type f | LC_ALL=C sort | while IFS= read -r file; do
            sha256_hash "$file"
        done > SHA256SUMS
    )
    rm -rf "$cache_entry"
    mv "$stage" "$cache_entry"
    find "$cache_root" -mindepth 1 -maxdepth 1 ! -name "$cache_key" -exec rm -rf {} +
}

# Read a source tree as tar and build it. Everything a release brings along goes to $work/<name>:
# the server, its list of breached passwords, its migrations.
build() {
    local name="$1" source="$work/source"
    # One path for both: `cargo` looks for changes where the first source was, and would hand out
    # its server again. Unpacked with the current time, the files are newer than that build.
    rm -rf "$source"
    mkdir "$source" "$work/$name"
    tar -x -m -C "$source"
    if [[ "$name" == new && -z "$previous" ]]; then
        cp tests/compat/probe.sql "$source/crates/oxi-auth-pg/migrations/20990101000000_probe.sql"
        sed -i 's/^pub const TABLES: &\[Table\] = &\[$/&\n    Table::new("compat_probe", Rights::Full, Rights::Read),/' \
            "$source/crates/oxi-auth-pg/src/schema.rs"
        grep -q compat_probe "$source/crates/oxi-auth-pg/src/schema.rs"
    fi
    (cd "$source" && CARGO_TARGET_DIR="$target" CARGO_INCREMENTAL=0 \
        cargo build --locked -p oxi-auth-server --message-format=json-render-diagnostics) \
        >"$work/$name/cargo.json"
    built_from_source "$name" "$source"
    cp "$target/debug/oxi-auth-server" "$work/$name/"
    cp "$source/crates/oxi-auth-providers/testdata/breached-test.bin" "$work/$name/breached.bin"
    cp -r "$source/crates/oxi-auth-pg/migrations" "$work/$name/migrations"
}

# `cargo` says of every crate whether it was built now or taken from an earlier build. Every crate of
# this workspace has to be built now, otherwise the server may be the one of the other release.
built_from_source() {
    local name="$1" kept
    kept="$(jq -rs --arg source "$(cd "$2" && pwd -P)/" '
        map(select(.reason == "compiler-artifact" and (.manifest_path | startswith($source))))
        | if any(.target.name == "oxi-auth-server" and .executable != null)
          then map(select(.fresh).target.name) | unique | join(" ")
          else "oxi-auth-server, cargo did not name it" end' "$work/$name/cargo.json")"
    if [[ -n "$kept" ]]; then
        echo "FAIL: the $name server has crates of an earlier build: $kept" >&2
        exit 1
    fi
}

this_commit() {
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git ls-files -z -co --exclude-standard | tar -c --null -T -
    else
        tar -c --exclude='./target' --exclude='./.git' --exclude='node_modules' .
    fi
}

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if [[ "$(git rev-parse --is-shallow-repository)" == true ||
          "$(git config --get remote.origin.tagOpt || true)" == --no-tags ]]; then
        echo "FAIL: compat needs full history and release tags" >&2
        exit 1
    fi
fi

previous="$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude '*-*' HEAD^ 2>/dev/null || true)"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
if [[ -z "$previous" ]] && git remote get-url origin >/dev/null 2>&1; then
    tags="$(git ls-remote --tags --refs origin 'refs/tags/v[0-9]*')"
    if [[ -n "$tags" ]] && ! git describe --tags --exact-match --match 'v[0-9]*' HEAD >/dev/null 2>&1; then
        echo "FAIL: release tags missing from this checkout; fetch the tags" >&2
        exit 1
    fi
fi
# A clone without tags must not pass for a project without releases.
if [[ -z "$previous" && "$version" != 1.0.0 ]]; then
    echo "FAIL: version $version, but no earlier release tag is here; fetch the tags" >&2
    exit 1
fi

if [[ -n "$previous" ]]; then
    echo "compat: release $previous and this commit"
    if [[ -n "${OXI_AUTH_COMPAT_OLD_CACHE_DIR:-}" ]]; then
        mkdir -p "$OXI_AUTH_COMPAT_OLD_CACHE_DIR"
        cache_root="$(cd "$OXI_AUTH_COMPAT_OLD_CACHE_DIR" && pwd -P)"
        prev_commit="$(git rev-parse "${previous}^{commit}")"
        rustc_hash="$({ uname -s -m; rustc -Vv; } | sha256_hash | awk '{print $1}')"
        cache_key="${prev_commit}-${rustc_hash:0:16}"
        cache_entry="${cache_root}/${cache_key}"
        if verify_cached_old "$cache_entry"; then
            echo "compat: reusing verified cached $previous ($prev_commit)"
            mkdir -p "$work/old"
            cp "$cache_entry/oxi-auth-server" "$work/old/"
            cp "$cache_entry/breached.bin" "$work/old/"
            cp -r "$cache_entry/migrations" "$work/old/migrations"
        else
            rm -rf "$cache_entry"
            git archive "$previous" | build old
            store_cached_old "$cache_root" "$cache_key" "$work/old"
        fi
    else
        git archive "$previous" | build old
    fi
else
    echo "compat: this commit and this commit with probe.sql"
    this_commit | build old
fi
this_commit | build new
if cmp -s "$work/old/oxi-auth-server" "$work/new/oxi-auth-server"; then
    # With probe.sql they always differ. Against a release they are equal when no code of the server
    # has changed since then, and the check below still has to pass.
    if [[ -z "$previous" ]]; then
        echo "FAIL: both servers are the same build" >&2
        exit 1
    fi
    echo "compat: no code of the server has changed since $previous, both servers are equal"
fi

OXI_AUTH_COMPAT_DIR="$work" cargo test --locked -p oxi-auth-compat --test mixed -- --nocapture
