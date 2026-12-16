#!/usr/bin/bash
# Lets systemd-cryptsetup measure the root volume's key into PCR 15 from the initrd.
#
# systemd 262 measures through systemd-pcrextend.socket. dracut 111 installs the systemd-pcrextend
# program but not its units, so the measurement is skipped. This module adds the units.
#
# Ruki includes it only in UKIs built with tpm.unlock = tpm2.

check() {
    require_binaries "$systemdutildir"/systemd-pcrextend || return 1
    return 255
}

depends() {
    echo systemd-pcrextend tpm2-tss
    return 0
}

install() {
    inst_multiple \
        "$systemdsystemunitdir"/systemd-pcrextend.socket \
        "$systemdsystemunitdir"/systemd-pcrextend@.service
    $SYSTEMCTL -q --root "$initdir" add-wants sockets.target systemd-pcrextend.socket
    inst_simple "$moddir/ruki-pcrextend.conf" \
        "$systemdsystemunitdir/systemd-cryptsetup@.service.d/ruki-pcrextend.conf"
}
