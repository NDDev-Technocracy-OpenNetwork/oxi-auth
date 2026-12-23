#!/usr/bin/env bash
# Build the previous and the current release and let them share one database.
#
# The previous release is the newest release tag before this commit, so nobody edits a version here.
# Before the first public tag, run the pair with a probe migration.
set -euo pipefail
cd "$(dirname "$0")/../.."

# A directory of its own: `cargo` tells the two sources apart only by the age of their files, so in
# a shared one it could take the server of one release for the other, here or in a later build.
target="${CARGO_TARGET_DIR:-$PWD/target}/compat"
mkdir -p "$target"
work="$(mktemp -d "$target/pair.XXXXXX")"
trap 'rm -rf "$work"' EXIT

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
    git archive "$previous" | build old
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
