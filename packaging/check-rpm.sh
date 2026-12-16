#!/usr/bin/bash
# Checks the version, files, scriptlets and requirements of a built RPM.
# Usage: check-rpm.sh RPM VERSION
set -euo pipefail
rpm="$1"; version="$2"
fail() { echo "check-rpm: $*" >&2; exit 1; }

[ "$(rpm -qp --qf '%{NAME} %{VERSION}' "$rpm")" = "ruki $version" ] || fail "unexpected name or version"
# The package also owns the dracut module's directory.
files="$("$(dirname "$0")"/install.sh list)"
want="$( (printf '/%s\n' $files; printf '%s\n' $files | sed -n 's|^\(usr/lib/dracut/modules.d/[^/]*\)/.*|/\1|p') | sort -u)"
got="$(rpm -qlp "$rpm" | grep -v '^/usr/share/\(doc\|licenses\)/\|^/usr/lib/\.build-id' | sort)"
[ "$got" = "$want" ] || { diff <(echo "$want") <(echo "$got") >&2; fail "unexpected file list"; }
rpm -qlp "$rpm" | grep -q '^/usr/share/doc/ruki/README.md$' || fail "README.md is missing"
units="$(printf '%s\n' $files | sed -n 's|^usr/lib/systemd/system/\([^/]*\.service\)$|\1|p' | xargs)"
[ "$units" = "ruki-boot-reconcile.service ruki-boot-confirm.service" ] || fail "unexpected units: $units"
rpm -qp --scripts "$rpm" | grep -q "$units" || fail "the systemd scriptlets are missing"
rpm -qp --requires "$rpm" | grep -q '^dracut >= 111' || fail "the dracut >= 111 requirement is missing"
echo "check-rpm: $(basename "$rpm") ok"
