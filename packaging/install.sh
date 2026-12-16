#!/usr/bin/bash
# Installs Ruki, for both the RPM and `make install`.
#
#   install.sh list             list the installed files
#   install.sh files DEST BIN   copy the files under DEST, with BIN as the ruki binary
#   install.sh install BIN      install on this system and enable the services (as root)
set -euo pipefail

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
units=(ruki-boot-reconcile.service ruki-boot-confirm.service)
module=usr/lib/dracut/modules.d/90ruki-pcrextend
# Path, mode and source. "-" is the ruki binary.
files=(
    "usr/bin/ruki 0755 -"
    "usr/lib/kernel/install.d/96-ruki.install 0755 kernel-install/96-ruki.install"
    "usr/lib/systemd/system/ruki-boot-reconcile.service 0644 systemd/ruki-boot-reconcile.service"
    "usr/lib/systemd/system/ruki-boot-confirm.service 0644 systemd/ruki-boot-confirm.service"
    "usr/lib/systemd/system-preset/80-ruki.preset 0644 systemd/80-ruki.preset"
    "$module/module-setup.sh 0755 dracut/90ruki-pcrextend/module-setup.sh"
    "$module/ruki-pcrextend.conf 0644 dracut/90ruki-pcrextend/ruki-pcrextend.conf"
)

fail() { echo "ruki: $*" >&2; exit 1; }

copy_files() { # copy_files DEST BIN
    local dest=$1 bin=$2 path mode from
    [ -x "$bin" ] || fail "$bin was not found. Run: make"
    for f in "${files[@]}"; do
        read -r path mode from <<<"$f"
        if [ "$from" = - ]; then from=$bin; else from=$src/$from; fi
        install -D -m "$mode" "$from" "$dest/$path"
    done
}

as_root_without_rpm() {
    [ "$(id -u)" = 0 ] || fail "this must be run as root. Use: sudo make install"
    if rpm -q ruki >/dev/null 2>&1; then
        fail "Ruki is already installed from its RPM package. To replace it, run: sudo dnf remove ruki"
    fi
}

case "${1:-}" in
list)
    [ $# = 1 ] || fail "usage: install.sh list"
    for f in "${files[@]}"; do
        read -r path _ <<<"$f"
        printf '%s\n' "$path"
    done
    ;;
files)
    [ $# = 3 ] || fail "usage: install.sh files DEST BIN"
    copy_files "$2" "$3"
    ;;
install)
    [ $# = 2 ] || fail "usage: install.sh install BIN"
    as_root_without_rpm
    first=yes
    # The same packages as Requires in ruki.spec.in.
    missing="$( (rpm -q dracut binutils systemd-boot-unsigned sbsigntools shim-x64 mokutil openssl systemd || true) \
        | sed -n 's/^package \(.*\) is not installed$/\1/p' | tr '\n' ' ')"
    [ -z "$missing" ] || fail "some packages are missing. Run: sudo dnf install $missing"
    if [ -e /usr/bin/ruki ]; then first=no; fi
    copy_files / "$2"
    systemctl daemon-reload
    # Keep the administrator's choice when Ruki is reinstalled.
    if [ "$first" = yes ]; then systemctl preset "${units[@]}"; fi
    echo "Ruki $(/usr/bin/ruki --version | cut -d' ' -f2) is installed."
    if [ -e /var/lib/ruki/ledger ]; then
        echo "If Ruki was disabled before, run: sudo ruki enable"
    fi
    ;;
*)
    fail "usage: install.sh list | files DEST BIN | install BIN"
    ;;
esac
