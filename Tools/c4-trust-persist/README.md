# c4-trust-persist

Update- and Patchman-safe persistence for local Control4 trust anchors and root SSH access on OS 4.x (and OS 3.x), designed for [`black-ops-drivers/Control4.Jailbreak`](https://github.com/black-ops-drivers/Control4.Jailbreak).

## Why Jailbreaks Get Wiped

Control4 controllers lose local trust anchors and SSH settings in two common ways:

1. **OS / component upgrades (`apt`):** On Yocto-based Control4 OS (`core*`, etc.), `ca-certs` and `mqtt-certs` ship without `Conffiles` (overwritten unconditionally on upgrade), and `upmand` invokes `apt-get` with `--force-confnew --force-confmiss` (overwriting `/etc/ssh/sshd_config` too):
   - `/opt/control4/etc/ssl/certs/clientca-prod.pem` *(or `/etc/openvpn/clientca-prod.pem` on OS 3.x)*
   - `/opt/control4/etc/ssl/certs/api.pem` *(OS 4.2)* and `/opt/control4/etc/ssl/certs/api-prod.pem` *(OS 4.3+, where `api.pem` becomes a symlink to `api-prod.pem` managed by `check_client_pem.sh`)*
   - `/etc/mosquitto/certs/ca-chain.pem` *(including the OS 4.3.0 RSA → ECDSA PKI rotation)*
   - `/etc/ssh/sshd_config`
2. **Silent remote Patchman patches (no OS update):** For example, `patch-replace-cert 3.0.2.755444` (`C4_Replace_Cert_Patch.755444`) replaces `api.pem` / `api-prod.pem` with ADI's 2026 `composerexpress_auth` certificate, stripping the appended custom JWT certificate (`Certs/jailbreak_api.pem`) and breaking MQTT JWT auth on port `8884` without an OS upgrade.

`api.pem` / `api-prod.pem` uses a **different** custom certificate (`Certs/jailbreak_api.pem`, `CN=composerexpress_auth`) than `clientca-prod.pem` and `ca-chain.pem` (`Certs/public.pem`, `CN=Control4 Corporation CA`), so each target is tracked independently.

## Design (Why Not `chattr +i` or Whole-File Backups?)

- **Never blocks updates:** `chattr +i` breaks `apt` package installation mid-upgrade.
- **Preserves legitimate Control4 certificate rotations:** Only your custom PEM certificates (multi-cert chains supported; rejects passing a full live C4 bundle) and SSH public keys are staged under `/mnt/internal/c4-trust-persist/` (`0700 root:root`). Official Control4 certificates are kept verbatim, and missing custom certs are appended by canonical **DER SHA-256 fingerprint** (handles CRLF, leading/trailing whitespace, `TRUSTED CERTIFICATE` via `-trustout`, deduplication, pre-rename TOCTOU checks, and symlink-aliased reload merging).
- **Expiry & clock safety:** Proactively warns 30 days before expiry (even while present); skips re-appending expired certs (`<24h`) to `clientca*.pem` (exiting non-zero rather than silently reporting OK) to avoid looping against `check_client_pem.sh` — **unless** every official cert in the target bundle also appears expired (e.g. far-future pre-NTP clock, or OS 4.3.0's pre-Patchman `api-prod.pem`), in which case it logs a warning and restores normally.
- **Fail-closed & symlink-safe:** Resolves symlinks and missing ancestors via `readlink -f` + `stat -L` (preserves symlinks such as OS 4.3.0's `api.pem -> /opt/control4/etc/ssl/certs/api-prod.pem` and exact owner/mode such as `0640 mosquitto:certusers`; refuses directories/FIFOs at `authorized_keys`). Sandbox `--root` mode strictly contains all ancestors and rejects `--root /`.
- **Hardened `sshd_config` & `authorized_keys`:**
  - Supports whitespace and `=` syntax; preserves quoted multi-path `AuthorizedKeysFile` values verbatim; inserts directives before the first `Include` or `Match` block (preserving `Match User snappy`, `PasswordAuthentication`, and `PermitRootLogin prohibit-password`).
  - Validates effective policy with `sshd -t` (with a temporary host-key fallback before first-boot keygen) and 5-tuple non-loopback `sshd -T -C user=root,host=remote.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport=22` (handles `Match LocalPort` and detects `AllowUsers`, `DenyUsers`, `AllowGroups`, `DenyGroups`, `AuthenticationMethods`, `ForceCommand`, and `ChrootDirectory` lockouts). Warns if root's shell in `/etc/passwd` is `nologin`/`false`.
  - Quote-aware OpenSSH option parser for `authorized_keys` (flags restricting options like `command="/bin/false"` on a saved key); checks and repairs `StrictModes` across `~`, `~/.ssh`, and `authorized_keys` (`go+w`, `u+r`, non-root owner).
- **Safe daemon reloads:** Never calls `systemctl restart sshd` (`Conflicts=sshd.service` on OS 4.x `sshd.socket`). Pidfiles must be non-symlink, single-line, `PID > 1`, and match both `argv[0]` basename and `/proc/<pid>/cmdline` before signaling. Sends `SIGTERM` (respawned cleanly by `sysmand`) only to daemons affected by a modified target: `mosquitto`, `mosquitto-jwt-auth`, `broker` (supports both the `/control4/bin/broker` wrapper — which traps `TERM` to kill `node` — and direct `node`), and `director` (only when `clientca-prod.pem` changed). Mid-`dpkg`/`apt` reloads and reloads at the tail of `dist-upgrade` / `full-upgrade` are merged and deferred to `/run/c4-trust-persist.pending-reload` (auto-cleared on reboot; flushed by `DPkg::Post-Invoke` on component/Patchman updates or by the hourly timer).
- **Zero extra dependencies & `noexec`-safe:** Pure POSIX `/bin/sh` + `awk` + `openssl` (`LC_ALL=C`, `umask 022`), non-blocking `flock -n` (BusyBox + util-linux compatible) with atomic `mkdir` fallback, always invoked via `/bin/sh`. Keep Unix `LF` line endings when copying from Windows.

## Automatic Triggers

1. **Boot (`c4-trust-persist.service`)** — `DefaultDependencies=no`, `After=sysinit.target local-fs.target systemd-remount-fs.service systemd-tmpfiles-setup.service`, `Before=sockets.target paths.target timers.target sshd.socket sshd.service check_client_pem.service sysman.service shutdown.target`, `WantedBy=sockets.target` (`--no-reload`, `TimeoutStartSec=60`, zero systemd ordering cycles).
2. **Post-`apt` (`/etc/apt/apt.conf.d/99-c4-trust-persist`)** — `DPkg::Post-Invoke` hook (`--from-apt --reload`, validated with `apt-config` before install, always exits `0` so `apt` is never broken).
3. **Live watcher (`c4-trust-persist-watch.path` + `.service`)** — deduplicated `PathChanged=` generated from `targets.conf` plus `sshd_config`, `sshd_config.d`, and `authorized_keys` (2 s debounce, `StartLimitBurst=12/60s`). The `.path` unit orders `After=c4-trust-persist.service` (not `sysman.service`) to keep `paths.target` cycle-free; the triggered `.service` orders `After=sysman.service`.
4. **Hourly safety-net timer (`c4-trust-persist.timer`)** — `OnBootSec=2m` + `OnCalendar=hourly` (+2 m jitter), ordered `After=c4-trust-persist.service` to keep `timers.target` cycle-free; unlike `OnUnitActiveSec`, `OnCalendar` keeps firing even after a prior oneshot failure.

*(On non-systemd SysVinit controllers such as legacy OS 3.x or EA-series devices, `install.sh` skips systemd units with a warning; invoke `/bin/sh /mnt/internal/c4-trust-persist/c4-trust-persist.sh --state-dir /mnt/internal/c4-trust-persist --no-reload --quiet` from `/etc/init.d` or `rc.local`.)*

## Usage

After jailbreaking your controller, copy `c4-trust-persist.sh`, `install.sh`, and your two **custom** public certs from your `Control4.Jailbreak` folder (`Certs/public.pem` and `Certs/jailbreak_api.pem` — **not** full controller bundles) to a temporary directory on the controller via SCP:

```sh
# 1. (Optional) Run isolated sandbox test suite (touches zero live files; supports TEST_SH=dash|bash|sh)
sh ./test_c4_trust_persist.sh

# 2. Install (snapshots root's current valid ~/.ssh/authorized_keys by default)
sh ./install.sh --ca /tmp/public.pem --api-cert /tmp/jailbreak_api.pem

# 3. Clean up staged copies from /tmp
rm -f /tmp/public.pem /tmp/jailbreak_api.pem /tmp/c4-trust-persist.sh /tmp/install.sh

# 4. Check status anytime (exit 0 = OK, exit 2 = drift, exit 1 = error)
/bin/sh /mnt/internal/c4-trust-persist/c4-trust-persist.sh --check

# 5. Dry-run without changing anything
/bin/sh /mnt/internal/c4-trust-persist/c4-trust-persist.sh --dry-run

# 6. Inspect restore/reload audit log
cat /mnt/internal/c4-trust-persist/history.log

# 7. Uninstall (leaves live certs & SSH untouched; add --purge to remove managed files from STATE_DIR)
/bin/sh /mnt/internal/c4-trust-persist/install.sh --uninstall --purge
```

## Verified Live Results (Control4 Core 3)

Tested end-to-end on a live Core 3 (`apt`-based systemd controller) across two consecutive official Update Manager OS upgrades and two live Patchman cert patches — **zero re-jailbreaks, zero SSH lockouts, zero systemd ordering cycles**, and Composer reconnected cleanly to both Director mTLS (`5021`) and MQTT JWT (`8884`) afterward:

| Scenario | What Control4 Changed | `c4-trust-persist` Result |
|---|---|---|
| **Cold reboot** | Full systemd boot sequence | Completed in `~1.55s` (`rc=0`) before `sshd.socket`, `check_client_pem.service`, and `sysman.service`; `0` ordering cycles |
| **OS `4.2.0.753182-res → 4.2.1.757028-res`** | `apt-get purge patch-*` + `mqtt-certs` `r2.0 → r2.2` + `dist-upgrade` | Restored `api.pem` (`2→3`) and `ca-chain.pem` (`2→3`, `0640 mosquitto:certusers`); deferred reload mid-`dpkg` & across `dist-upgrade`; SSH & units survived reboot |
| **Live Patchman on `4.2.1`** | `patch-replace-cert 3.0.2.755444` replaced `api.pem` with ADI 2026 cert | Restored `api.pem` (`1→2`, preserving ADI 2026 + custom cert); reloaded `mosquitto-jwt-auth` + `broker` (`director` untouched) |
| **OS `4.2.1.757028-res → 4.3.0.766029-res`** | `ca-certs 4.3.0-r4.6` wiped `clientca-prod.pem` and renamed `api.pem → api-prod.pem` (symlink); `mqtt-certs` rotated RSA → Lehi 2056 ECDSA `ca-chain.pem`; `openssh-sshd`, `systemd`, `sysman`, `upmand` upgraded | Restored `clientca-prod.pem` (`4→5`, `0644 root:root`), `api-prod.pem` (`1→2`, symlink preserved with 0 duplicates), and new ECDSA `ca-chain.pem` (`2→3`, `0640 mosquitto:certusers`); merged/deferred reloads through reboot; all 3 units + apt hook intact, `0` ordering cycles |
| **Live Patchman on `4.3.0`** | `patch-replace-cert 3.0.2.755444` replaced `api-prod.pem` via `api.pem` symlink | Restored `api.pem → api-prod.pem` (`1→2`, ADI 2026 + custom cert); reloaded `mosquitto-jwt-auth` + `broker`; Composer authenticated on Director `5021`, MQTT `8884`, and `POST /api/v1/localjwt` |

## Optional `UI/Jailbreak.cs` Integration (Future Follow-Up)

This tool is intentionally standalone first. If bundled directly into the Windows app later:

1. Embed `c4-trust-persist.sh` and `install.sh` (ensuring `LF` line endings; `UploadFile` should strip `\r`).
2. **In `PatchDirector(...)`** (after `PatchControllerApiPem(log, scp, ssh)`), on systemd controllers (`command -v systemctl >/dev/null 2>&1`), upload the two scripts + `Certs/{Constants.CaPublicPemFileName}` + `Certs/{Constants.JailbreakApiPemFileName}` (if present) into a `0700` temp dir under `/tmp` and run:
   ```sh
   sh /tmp/c4tp/install.sh --ca /tmp/c4tp/public.pem --api-cert /tmp/c4tp/jailbreak_api.pem && rm -rf /tmp/c4tp
   ```
   *(If `jailbreak_api.pem` is absent on pre-4.2 controllers, omit `--api-cert`.)*
3. **In `UnpatchDirector(...)`** (**before** stripping certs or `authorized_keys` so the `.path` watcher does not restore them):
   ```sh
   if [ -f /mnt/internal/c4-trust-persist/install.sh ]; then
       /bin/sh /mnt/internal/c4-trust-persist/install.sh --uninstall --purge
   fi
   ```

## Notes & Limitations

- **Re-running after cert rotation:** If you regenerate certs in `Control4.Jailbreak`, re-run `install.sh --ca ... --api-cert ...` (validates everything before updating `$STATE_DIR`, safe for same-file inputs).
- **Revert order:** Always run `install.sh --uninstall --purge` *before* clicking Revert / stripping certificates so the live watcher does not immediately re-append them.
- **SSH key auth vs. password auth:** `c4-trust-persist` preserves `PasswordAuthentication` as configured and does **not** force `PasswordAuthentication yes`. Controllers relying solely on root password login should install an SSH public key into `authorized_keys` first.
- **Out of scope:** A full USB factory recovery or A/B read-only rootfs migration wipes `/etc/systemd/system`; masking/firewalling `sshd.socket`, locking `root` in `/etc/shadow`, relocating cert directories (logged as a warning if 0 targets exist), or shipping explicit `Match User root` / `DenyUsers` / `ForceCommand` lockouts (detected and logged as `ERROR` by `--check`, not auto-rewritten) require manual recovery. Composer's own client certificate and local JWT cache are managed separately on the Windows PC.
- **License:** MIT (same as `Control4.Jailbreak`).
