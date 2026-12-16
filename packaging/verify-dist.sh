#!/usr/bin/bash
# Checks the release files in dist/, then builds and tests Ruki from them offline. The empty
# CARGO_HOME ensures that every dependency comes from the vendor archive.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist="$root/dist"
fail() { echo "verify-dist: $*" >&2; exit 1; }

(cd "$dist" && sha256sum --strict -c SHA256SUMS) || fail "the checksums do not match"
version="$(sed -n 's/^Version: *//p' "$dist/ruki.spec")"
name="ruki-$version"
grep -q '@[A-Z]*@' "$dist/ruki.spec" && fail "ruki.spec has an unfilled placeholder"

members="$(tar -tzf "$dist/$name.tar.gz")"
[ "$(printf '%s\n' "$members" | cut -d/ -f1 | sort -u)" = "$name" ] || fail "the source archive has unexpected top-level files"
if printf '%s\n' "$members" | grep -E "^$name/(\.git|target|dist|vendor)(/|$)"; then
    fail "the source archive contains repository or build files"
fi
[ "$(tar -tzf "$dist/$name-vendor.tar.gz" | cut -d/ -f1 | sort -u)" = vendor ] || fail "the vendor archive has unexpected top-level files"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
tar -xzf "$dist/$name.tar.gz" -C "$work"
tar -xzf "$dist/$name-vendor.tar.gz" -C "$work/$name"
grep -qx "version = \"$version\"" "$work/$name/Cargo.toml" || fail "ruki.spec and Cargo.toml have different versions"
mkdir -p "$work/cargo-home" "$work/$name/.cargo"
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n' \
    >"$work/$name/.cargo/config.toml"
cd "$work/$name"
CARGO_HOME="$work/cargo-home" cargo build --release --locked --offline -p ruki
CARGO_HOME="$work/cargo-home" cargo test --release --locked --offline --workspace --quiet
[ "$(target/release/ruki --version)" = "ruki $version" ] || fail "the binary does not report $version"
# The archive must contain every file that the package installs.
packaging/install.sh files "$work/stage" target/release/ruki
[ "$(cd "$work/stage" && find . -type f | sed 's|^\./||' | sort)" = "$(packaging/install.sh list | sort)" ] \
    || fail "the installed files do not match install.sh list"
echo "verify-dist: $name ok"
