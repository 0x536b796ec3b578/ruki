# Ruki

Ruki boots Fedora Linux directly from signed Unified Kernel Images (UKIs) and can unlock the
encrypted root volume with the TPM2.

- Builds and signs a UKI for every installed kernel, with your own Secure Boot key.
- Tries each new kernel once and makes it the default only after a healthy boot; a failed trial
  falls back to the previous one.
- Keeps Fedora's GRUB entry untouched as a fallback, and removes old builds itself.
- Optionally unlocks the LUKS2 root volume with the TPM2, without a passphrase.

## Installation

Ruki runs on Fedora 45 or later (x86_64, UEFI, Secure Boot). Both methods install the same files:
the `ruki` command, two boot services, a kernel-install plugin and a dracut module.

**RPM package** (recommended):

```sh
sudo dnf install ./ruki-1.0.0-1.fc45.x86_64.rpm
```

**From a source checkout** (needs `cargo`, `rust` and `make`; `make install` checks that the
packages Ruki uses at run time are installed and names any that are missing):

```sh
make
sudo make install
```

The RPM is removed with `sudo dnf remove ruki`: the firmware boots Fedora's GRUB entry again, and
your signing key, Ruki's state, the LUKS2 keyslots and the TPM2 enrollment are kept. A source
installation has no uninstall command; use the RPM if you may want to remove Ruki later.

## Setup

1. Create the signing key and `/etc/ruki/ruki.conf`:

   ```sh
   sudo ruki key init
   ```

2. To unlock the disk with the TPM2, enable it now, before the first UKI is built. Set these lines in
   `/etc/ruki/ruki.conf` and install `tpm2-tools`:

   ```
   tpm.unlock = tpm2
   tpm.root_luks_uuid = <UUID>
   ```

   The UUID is the one of the `crypto_LUKS` partition, not of the file system in it:

   ```sh
   lsblk -o NAME,FSTYPE,UUID
   ```

3. Enroll the certificate with Secure Boot and reboot. Choose a one-time password. MokManager asks
   for it at the next boot (*Enroll MOK* → *Continue* → *Yes*):

   ```sh
   sudo mokutil --import /etc/ruki/keys/uki-signing.der
   sudo systemctl reboot
   ```

4. Build the first UKI and reboot:

   ```sh
   sudo ruki update
   sudo systemctl reboot
   ```

5. This boot is a trial. Do not restart the system until Ruki has confirmed it, which takes about
   3 minutes. Then the UKI is the default:

   ```sh
   # "Ruki: OK"
   sudo ruki status
   ```

Kernel updates go through the same trial automatically. If a trial boot was interrupted by a restart,
`sudo ruki status` shows the command that tries it again (`sudo ruki boot stage <BUILD>`).

## TPM2 unlocking

With `tpm.unlock` enabled in the setup above, and once `sudo ruki status` reports `Ruki: OK`:

```sh
# Asks for the disk passphrase. Add `--pin` to require a PIN at boot.
sudo ruki tpm enroll
sudo systemctl reboot
# "TPM2 unlock: Active"
sudo ruki tpm status
```

From then on the root volume unlocks without a passphrase. The disk passphrase stays valid: the
boot asks for it whenever the TPM2 cannot unlock, for example when booting Fedora's GRUB entry.
`sudo ruki tpm recovery-key` optionally adds a generated recovery key as a second fallback.

The enrollment is tied to your Secure Boot trust state and Ruki's signing key, not to a kernel.

| Command | What it does |
|---|---|
| `sudo ruki tpm enroll` | Creates the TPM2 enrollment, once. |
| `sudo ruki tpm reseal` | Replaces the existing enrollment with one sealed to the current trusted state. |
| `sudo ruki tpm status` | Says whether the enrollment is usable and, if not, why. |

- **Nothing to do** after `sudo dnf update` or `sudo dnf upgrade`, a new kernel, or any UKI Ruki
  builds and signs with the same key. Kernel updates are automatic; they never require resealing.
- **Reseal** after you rotate Ruki's signing key (`sudo ruki key rotate`), after a change to the
  firmware's Secure Boot keys or revocation list, after the TPM was cleared or replaced, or to add
  or remove the PIN (`--pin`). Resealing asks for the disk passphrase (or recovery key), saves and
  verifies a backup of the LUKS2 header, then replaces the existing TPM2 enrollment.

If the boot asks for the passphrase on Ruki's own entry, `sudo ruki tpm status` tells you whether
resealing is needed.

## Scripting

Every command accepts `--json`. The exit status is 0 on success and 3 when the command completed with
warnings. Any other status is a failure, which the `outcome` field names. Error messages go to stderr.

## Contributing

Bug reports, ideas and pull requests are welcome. For a bug, please include your Fedora version and the
output of `sudo ruki status`. For a larger change, open an issue first so we can discuss it.

## License

MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
