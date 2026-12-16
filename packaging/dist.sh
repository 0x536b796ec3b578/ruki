#!/usr/bin/bash
# Creates the release files in dist/:
#   ruki-VERSION.tar.gz          source code
#   ruki-VERSION-vendor.tar.gz   dependencies, for offline builds
#   ruki.spec                    RPM spec file
#   SHA256SUMS                   checksums
# File dates come from SOURCE_DATE_EPOCH, or from the last commit.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist="$root/dist"
fail() { echo "dist: $*" >&2; exit 1; }

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")"
[ -n "$version" ] || fail "Cargo.toml has no version"
top="$(sed -n '/^%changelog/{n;p;q}' "$root/packaging/ruki.spec.in")"
case "$top" in *" - $version-1") ;; *) fail "ruki.spec.in has no changelog entry for $version-1. The latest is: $top" ;; esac
epoch="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct HEAD 2>/dev/null || true)}"
[ -n "$epoch" ] || fail "there is no commit to take the date from. Set SOURCE_DATE_EPOCH"

name="ruki-$version"
mkdir -p "$dist"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# The same source always gives the same archive.
pack() { # pack DIR OUTPUT MEMBER
    tar -C "$1" --owner=0 --group=0 --numeric-owner --sort=name --mtime="@$epoch" \
        --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime -cf - "$3" | gzip -n -9 >"$2"
}

mkdir -p "$work/$name"
git -C "$root" ls-files -z --cached --others --exclude-standard \
    | (cd "$root" && xargs -0 cp --parents -t "$work/$name")
pack "$work" "$dist/$name.tar.gz" "$name"

(cd "$work/$name" && cargo vendor --locked --versioned-dirs vendor >/dev/null)
pack "$work/$name" "$dist/$name-vendor.tar.gz" vendor

sed "s/@VERSION@/$version/" "$root/packaging/ruki.spec.in" >"$dist/ruki.spec"
touch -d "@$epoch" "$dist/ruki.spec"

(cd "$dist" && sha256sum "$name.tar.gz" "$name-vendor.tar.gz" ruki.spec | tee SHA256SUMS)
