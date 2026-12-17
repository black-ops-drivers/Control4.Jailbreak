#!/bin/sh
# install.sh — Install, update, or uninstall c4-trust-persist on a Control4 controller.
#
# Usage:
#   install.sh --ca <ca.pem> [--api-cert <api.pem>] [--authorized-keys <file>] [OPTIONS]
#   install.sh --uninstall [--purge] [--state-dir DIR]
#
# Options:
#   --ca FILE               Custom Composer CA cert PEM (supports multi-cert chains; NOT full C4 bundle)
#   --api-cert FILE         Custom API JWT cert PEM (for api.pem, OS 4.2+; supports multi-cert)
#   --authorized-keys FILE  SSH public keys to preserve (default: snapshot root's current valid keys)
#   --no-ssh-keys           Do not manage authorized_keys (removes saved keys; still protects sshd_config)
#   --no-watch              Do not install systemd.path watcher or timer (boot + apt hook only)
#   --state-dir DIR         Install directory (default: /mnt/internal/c4-trust-persist)
#   --uninstall             Remove systemd units and apt hook (leaves live certs & SSH untouched)
#   --purge                 With --uninstall, remove managed files from STATE_DIR (never blind rm -rf)
#   -h, --help              Show help

set -eu
LC_ALL=C
export LC_ALL
umask 022

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
STATE_DIR="/mnt/internal/c4-trust-persist"
CA_FILE=""
API_FILE=""
AK_FILE=""
AK_EXPLICIT=0
NO_SSH_KEYS=0
NO_WATCH=0
UNINSTALL=0
PURGE=0

UNIT_DIR="/etc/systemd/system"
APT_HOOK="/etc/apt/apt.conf.d/99-c4-trust-persist"
TMPWORK=""
ACTIVE_TMP=""

die() { echo "ERROR: $*" >&2; exit 1; }

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

cleanup() {
    if [ -n "$ACTIVE_TMP" ] && [ -e "$ACTIVE_TMP" ]; then
        rm -f "$ACTIVE_TMP" 2>/dev/null || true
        ACTIVE_TMP=""
    fi
    if [ -n "$TMPWORK" ] && [ -d "$TMPWORK" ]; then
        rm -rf "$TMPWORK" 2>/dev/null || true
        TMPWORK=""
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

validate_safe_abs_path() {
    label="$1"
    val="$2"
    [ -n "$val" ] || die "$label must not be empty"
    case "$val" in
        /*) ;;
        *)  die "$label must be an absolute path: $val" ;;
    esac
    case "$val" in
        *[!A-Za-z0-9_./-]*)
            die "$label contains disallowed characters (allowed: A-Za-z0-9_./-): $val"
            ;;
        */../*|*/..|..)
            die "$label must not contain '..': $val"
            ;;
    esac
    norm="$(printf '%s' "$val" | sed 's:/*$::')"
    [ -n "$norm" ] || die "$label must not be /"
    printf '%s' "$norm"
}

has_systemd() {
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && [ -d "$UNIT_DIR" ]
}

resolve_root_home() {
    rh="$(awk -F: '$1 == "root" { print $6; exit }' /etc/passwd 2>/dev/null || true)"
    if [ -n "$rh" ]; then
        printf '%s' "$rh"
    elif [ -d /home/root ]; then
        printf '/home/root'
    else
        printf '/root'
    fi
}

# Atomic same-directory install: chown before chmod, tracks ACTIVE_TMP for cleanup (H6, M3, M7)
atomic_copy() {
    src="$1"
    dst="$2"
    mode="$3"
    dir="$(dirname -- "$dst")"
    tmp="$(mktemp "${dir}/.c4tp-inst.XXXXXX")"
    ACTIVE_TMP="$tmp"
    chown 0:0 "$tmp"
    chmod "$mode" "$tmp"
    cat "$src" > "$tmp"
    mv -f "$tmp" "$dst"
    ACTIVE_TMP=""
}

# Reject passing a live managed target bundle directly as --ca / --api-cert (M2)
reject_live_target_input() {
    inp="$1"
    label="$2"
    rinp="$(readlink -f "$inp" 2>/dev/null || printf '%s' "$inp")"
    for lp in /opt/control4/etc/ssl/certs/clientca-prod.pem \
              /opt/control4/etc/ssl/certs/api.pem \
              /opt/control4/etc/ssl/certs/api-prod.pem \
              /etc/mosquitto/certs/ca-chain.pem \
              /etc/openvpn/clientca-prod.pem \
              /etc/openvpn/api.pem \
              /etc/openvpn/api-prod.pem; do
        rlp="$(readlink -f "$lp" 2>/dev/null || printf '%s' "$lp")"
        if [ "$rinp" = "$lp" ] || [ "$rinp" = "$rlp" ]; then
            die "$label must be your custom certificate file ONLY, not live bundle $lp"
        fi
    done
}

# Validate and canonicalize ALL X.509 certificates in a PEM file into $out_tmp (multi-cert & indent safe) (H5, M2, M5)
stage_pem_bundle() {
    src="$1"
    out_tmp="$2"
    label="$3"
    [ -s "$src" ] || die "$label file missing or empty: $src"
    reject_live_target_input "$src" "$label"

    sdir="${TMPWORK}/pem_${label}"
    rm -rf "$sdir"
    mkdir -p "$sdir"
    awk -v dir="$sdir" '
        { sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
        /^-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----$/ {
            if (in_c) exit 3
            in_c = 1; n++; f = sprintf("%s/c_%04d.pem", dir, n); print > f; next
        }
        /^-----END (TRUSTED |X509 )?CERTIFICATE-----$/ {
            if (!in_c) exit 4
            print > f; close(f); in_c = 0; next
        }
        in_c { if ($0 != "") print > f }
        END { if (in_c) exit 2 }
    ' "$src" || die "$label PEM syntax error (truncated or nested block): $src"

    : > "$out_tmp"
    cnt=0
    for cf in "$sdir"/c_*.pem; do
        [ -e "$cf" ] || break
        xflag=""
        head -n 1 "$cf" | grep -Fq -- "BEGIN TRUSTED CERTIFICATE" && xflag="-trustout"
        openssl x509 -in "$cf" $xflag >> "$out_tmp" 2>/dev/null || die "$label contains an invalid X.509 certificate: $src"
        cnt=$((cnt + 1))
    done
    [ "$cnt" -ge 1 ] || die "$label contains 0 valid X.509 certificates: $src"
    if [ "$cnt" -gt 3 ]; then
        echo "WARNING: $label contains $cnt certificates — ensure this is only your custom CA/chain, not a full official bundle." >&2
    fi
}

count_valid_ak() {
    awk '
        {
            s = $0; sub(/\r$/, "", s); sub(/^[ \t]+/, "", s)
            if (s == "" || substr(s,1,1) == "#") next
            ntok = 0; len = length(s); i = 1
            while (i <= len) {
                while (i <= len && (substr(s,i,1)==" " || substr(s,i,1)=="\t")) i++
                if (i > len) break
                tok = ""; inq = 0
                while (i <= len) {
                    ch = substr(s,i,1)
                    if (inq) {
                        tok = tok ch
                        if (ch == "\\" && i < len) { i++; tok = tok substr(s,i,1) }
                        else if (ch == "\"") inq = 0
                    } else {
                        if (ch == " " || ch == "\t") break
                        if (ch == "\"") inq = 1
                        tok = tok ch
                    }
                    i++
                }
                ntok++; toks[ntok] = tok
            }
            for (k = 1; k <= 2 && k < ntok; k++) {
                if (toks[k] ~ /^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/ &&
                    length(toks[k+1]) >= 20 && toks[k+1] ~ /^[A-Za-z0-9+\/]+=*$/) {
                    cnt++; break
                }
            }
        }
        END { print cnt + 0 }
    ' "$1"
}

print_pem_fps() {
    pem="$1"
    prefix="$2"
    pdir="${TMPWORK}/fp_${prefix}"
    rm -rf "$pdir"
    mkdir -p "$pdir"
    awk -v dir="$pdir" '
        /^[ \t]*-----BEGIN /{ in_c=1; n++; f=sprintf("%s/%04d.pem",dir,n) }
        in_c{ print > f }
        /^[ \t]*-----END /{ close(f); in_c=0 }
    ' "$pem"
    for cf in "$pdir"/*.pem; do
        [ -e "$cf" ] || break
        fp="$(openssl x509 -in "$cf" -noout -fingerprint -sha256 | sed 's/^[^=]*=//')"
        printf '  %-13s: %s\n' "$prefix" "$fp"
    done
}

require_arg() {
    [ "$2" -ge 2 ] || die "option $1 requires a value"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ca)              require_arg "$1" "$#"; shift; CA_FILE="$1" ;;
        --api-cert)        require_arg "$1" "$#"; shift; API_FILE="$1" ;;
        --authorized-keys) require_arg "$1" "$#"; shift; AK_FILE="$1"; AK_EXPLICIT=1 ;;
        --no-ssh-keys)     NO_SSH_KEYS=1 ;;
        --no-watch)        NO_WATCH=1 ;;
        --state-dir)       require_arg "$1" "$#"; shift; STATE_DIR="$1" ;;
        --uninstall)       UNINSTALL=1 ;;
        --purge)           PURGE=1 ;;
        -h|--help)         usage; exit 0 ;;
        *)                 die "unknown option: $1" ;;
    esac
    shift
done

[ "$PURGE" -eq 0 ] || [ "$UNINSTALL" -eq 1 ] || die "--purge can only be used with --uninstall"
STATE_DIR="$(validate_safe_abs_path "--state-dir" "$STATE_DIR")"

for tool in awk openssl cmp mktemp stat tail sed grep tr wc head; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

[ "$(id -u)" -eq 0 ] || die "must be run as root"

disable_watch_units() {
    if has_systemd; then
        systemctl disable --now c4-trust-persist-watch.path 2>/dev/null || true
        systemctl disable --now c4-trust-persist.timer 2>/dev/null || true
        systemctl stop c4-trust-persist-watch.service 2>/dev/null || true
        rm -f "${UNIT_DIR}/c4-trust-persist-watch.path" \
              "${UNIT_DIR}/c4-trust-persist-watch.service" \
              "${UNIT_DIR}/c4-trust-persist.timer"
    fi
}

if [ "$UNINSTALL" -eq 1 ]; then
    # Validate --purge marker files BEFORE touching any live unit or apt hook (C4, M1)
    if [ "$PURGE" -eq 1 ]; then
        if [ -L "$STATE_DIR" ] || [ ! -d "$STATE_DIR" ] || [ ! -f "${STATE_DIR}/c4-trust-persist.sh" ] || [ ! -f "${STATE_DIR}/targets.conf" ]; then
            die "refusing --purge: $STATE_DIR is a symlink or does not contain c4-trust-persist marker files (nothing was modified)"
        fi
    fi

    echo "Uninstalling c4-trust-persist (live certs and SSH config are NOT modified)..."
    if has_systemd; then
        disable_watch_units
        systemctl disable --now c4-trust-persist.service 2>/dev/null || true
        rm -f "${UNIT_DIR}/c4-trust-persist.service"
        systemctl daemon-reload 2>/dev/null || true
        systemctl reset-failed c4-trust-persist.service c4-trust-persist-watch.service c4-trust-persist-watch.path c4-trust-persist.timer 2>/dev/null || true
    fi
    rm -f "$APT_HOOK" /run/c4-trust-persist.lock /run/c4-trust-persist.pending-reload /run/c4-trust-persist.pending-reload.tmp.*
    rm -rf /run/c4-trust-persist.lock.d
    if [ "$PURGE" -eq 1 ]; then
        rm -f "${STATE_DIR}/c4-trust-persist.sh" \
              "${STATE_DIR}/install.sh" \
              "${STATE_DIR}/targets.conf" \
              "${STATE_DIR}/authorized_keys" \
              "${STATE_DIR}/history.log" \
              "${STATE_DIR}/history.log.tmp."* \
              "${STATE_DIR}/.pending-reload" \
              "${STATE_DIR}/.pending-reload.tmp."* \
              "${STATE_DIR}/.c4-trust-persist.lock" \
              "${STATE_DIR}/certs/ca.pem" \
              "${STATE_DIR}/certs/api.pem"
        rm -rf "${STATE_DIR}/.c4-trust-persist.lock.d"
        rmdir "${STATE_DIR}/certs" 2>/dev/null || true
        rmdir "$STATE_DIR" 2>/dev/null || echo "Note: $STATE_DIR not empty; left unmanaged files intact."
        echo "Purged managed files from $STATE_DIR"
    else
        echo "Kept state directory $STATE_DIR (pass --purge to remove managed files)"
    fi
    echo "Uninstall complete."
    exit 0
fi

# --- Phase 1: Validate & stage EVERYTHING into TMPWORK before touching STATE_DIR (M2) ---
[ -f "${SCRIPT_DIR}/c4-trust-persist.sh" ] || die "c4-trust-persist.sh not found next to install.sh"
[ -n "$CA_FILE" ] || die "--ca <file> is required"
[ ! -L "$STATE_DIR" ] || die "--state-dir must not be a symlink: $STATE_DIR"

RHOME="$(validate_safe_abs_path "root home" "$(resolve_root_home)")"

if [ "$NO_SSH_KEYS" -eq 0 ]; then
    if [ "$AK_EXPLICIT" -eq 1 ]; then
        [ -s "$AK_FILE" ] || die "--authorized-keys file missing or empty: $AK_FILE"
        [ "$(count_valid_ak "$AK_FILE")" -ge 1 ] || die "--authorized-keys file contains 0 valid SSH public keys: $AK_FILE"
    elif [ -s "${RHOME}/.ssh/authorized_keys" ]; then
        if [ "$(count_valid_ak "${RHOME}/.ssh/authorized_keys")" -ge 1 ]; then
            AK_FILE="${RHOME}/.ssh/authorized_keys"
        else
            echo "WARNING: ${RHOME}/.ssh/authorized_keys contains 0 valid SSH public keys — skipping SSH key backup." >&2
        fi
    fi
fi

TMPWORK="$(mktemp -d "${TMPDIR:-/tmp}/c4tp-instwork.XXXXXX")"
chmod 0700 "$TMPWORK"

stage_pem_bundle "$CA_FILE" "${TMPWORK}/staged_ca.pem" "ca"
if [ -n "$API_FILE" ]; then
    stage_pem_bundle "$API_FILE" "${TMPWORK}/staged_api.pem" "api"
fi

# Validate APT hook syntax in isolation BEFORE touching /etc/apt/apt.conf.d (L2)
apt_tmp="${TMPWORK}/99-c4-trust-persist"
cat > "$apt_tmp" <<EOF
// Re-apply local Control4 trust anchors & SSH access after apt package upgrades.
// Append-only, fail-closed, and always exits 0 so apt upgrades are never disrupted.
DPkg::Post-Invoke { "if [ -r ${STATE_DIR}/c4-trust-persist.sh ]; then /bin/sh ${STATE_DIR}/c4-trust-persist.sh --state-dir ${STATE_DIR} --from-apt --reload --quiet || true; fi"; };
EOF
if [ -d /etc/apt/apt.conf.d ] && command -v apt-config >/dev/null 2>&1; then
    empty_parts="${TMPWORK}/empty_apt_parts"
    mkdir -p "$empty_parts"
    apt-config -o "Dir::Etc::Main=/dev/null" -o "Dir::Etc::Parts=${empty_parts}" -c "$apt_tmp" dump >/dev/null 2>&1 \
        || die "generated APT hook failed apt-config validation (nothing installed)"
fi

# --- Phase 2: Commit validated files atomically into root-only STATE_DIR (0700) ---
mkdir -p "${STATE_DIR}/certs"
chown 0:0 "$STATE_DIR" "${STATE_DIR}/certs"
chmod 0700 "$STATE_DIR" "${STATE_DIR}/certs"

atomic_copy "${TMPWORK}/staged_ca.pem" "${STATE_DIR}/certs/ca.pem" 0644
if [ -n "$API_FILE" ]; then
    atomic_copy "${TMPWORK}/staged_api.pem" "${STATE_DIR}/certs/api.pem" 0644
else
    rm -f "${STATE_DIR}/certs/api.pem"
fi

atomic_copy "${SCRIPT_DIR}/c4-trust-persist.sh" "${STATE_DIR}/c4-trust-persist.sh" 0755
atomic_copy "${SCRIPT_DIR}/install.sh" "${STATE_DIR}/install.sh" 0755

if [ "$NO_SSH_KEYS" -eq 1 ]; then
    rm -f "${STATE_DIR}/authorized_keys"
elif [ -n "$AK_FILE" ] && [ -s "$AK_FILE" ]; then
    atomic_copy "$AK_FILE" "${STATE_DIR}/authorized_keys" 0600
fi

# Write targets.conf (both OS 4.x and OS 3.x with complete reload service lists; absent targets safely skipped) (M10)
tconf_tmp="${TMPWORK}/targets.conf"
cat > "$tconf_tmp" <<'EOF'
# cert_relpath|target_path|default_mode|default_owner|reload_services
certs/ca.pem|/opt/control4/etc/ssl/certs/clientca-prod.pem|0644|root:root|nginx,mosquitto-jwt-auth,broker,director
certs/ca.pem|/etc/mosquitto/certs/ca-chain.pem|0640|mosquitto:certusers|mosquitto,mosquitto-jwt-auth
certs/ca.pem|/etc/openvpn/clientca-prod.pem|0644|root:root|nginx,mosquitto-jwt-auth,broker,director
EOF
if [ -n "$API_FILE" ]; then
    cat >> "$tconf_tmp" <<'EOF'
certs/api.pem|/opt/control4/etc/ssl/certs/api.pem|0644|root:root|mosquitto-jwt-auth,broker
certs/api.pem|/opt/control4/etc/ssl/certs/api-prod.pem|0644|root:root|mosquitto-jwt-auth,broker
certs/api.pem|/etc/openvpn/api.pem|0644|root:root|mosquitto-jwt-auth,broker
certs/api.pem|/etc/openvpn/api-prod.pem|0644|root:root|mosquitto-jwt-auth,broker
EOF
fi
atomic_copy "$tconf_tmp" "${STATE_DIR}/targets.conf" 0644

echo "Running dry-run verification..."
/bin/sh "${STATE_DIR}/c4-trust-persist.sh" --state-dir "$STATE_DIR" --dry-run

if [ -d /etc/apt/apt.conf.d ]; then
    atomic_copy "$apt_tmp" "$APT_HOOK" 0644
    echo "Installed APT hook: $APT_HOOK"
fi

# Helper: emit deduplicated PathChanged= lines (resolving symlinks if present) (L2)
add_watch_path() {
    wp="$1"
    wlist="$2"
    [ -n "$wp" ] || return 0
    if ! grep -Fqx -- "$wp" "$wlist"; then
        printf '%s\n' "$wp" >> "$wlist"
        printf 'PathChanged=%s\n' "$wp"
    fi
    if [ -L "$wp" ] && [ -e "$wp" ]; then
        rt="$(readlink -f "$wp" 2>/dev/null || true)"
        if [ -n "$rt" ] && ! grep -Fqx -- "$rt" "$wlist"; then
            printf '%s\n' "$rt" >> "$wlist"
            printf 'PathChanged=%s\n' "$rt"
        fi
    fi
}

# Install systemd units only when systemd is PID 1 (C1, H2, H4, H9, L2, M1)
if has_systemd; then
    # After=sysinit.target avoids mount cycles with separate /mnt/internal mounts;
    # DefaultDependencies=no + Before=sockets.target keeps it ahead of sshd.socket, sshd.service,
    # check_client_pem.service, and sysman.service without depending on basic.target.
    boot_tmp="${TMPWORK}/c4-trust-persist.service"
    cat > "$boot_tmp" <<EOF
[Unit]
Description=Ensure Control4 local trust anchors and SSH access (boot)
DefaultDependencies=no
After=sysinit.target local-fs.target systemd-remount-fs.service systemd-tmpfiles-setup.service
RequiresMountsFor=${STATE_DIR}
Before=sockets.target paths.target timers.target sshd.socket sshd.service check_client_pem.service sysman.service shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=/bin/sh ${STATE_DIR}/c4-trust-persist.sh --state-dir ${STATE_DIR} --no-reload --quiet
TimeoutStartSec=60
RemainAfterExit=yes

[Install]
WantedBy=sockets.target
EOF
    atomic_copy "$boot_tmp" "${UNIT_DIR}/c4-trust-persist.service" 0644

    if [ "$NO_WATCH" -eq 0 ]; then
        wsvc_tmp="${TMPWORK}/c4-trust-persist-watch.service"
        cat > "$wsvc_tmp" <<EOF
[Unit]
Description=Restore Control4 local trust anchors and SSH access after live change
After=sysman.service
RequiresMountsFor=${STATE_DIR}
StartLimitIntervalSec=60
StartLimitBurst=12

[Service]
Type=oneshot
ExecStart=/bin/sh ${STATE_DIR}/c4-trust-persist.sh --state-dir ${STATE_DIR} --delay 2 --reload --quiet
TimeoutStartSec=60
EOF
        atomic_copy "$wsvc_tmp" "${UNIT_DIR}/c4-trust-persist-watch.service" 0644

        # Note: .path units implicitly get Before=paths.target -> basic.target, so NEVER put
        # After=sysman.service here (would create a paths.target <-> sysman.service cycle!).
        # Ordering After=c4-trust-persist.service arms the watch right after boot restore;
        # c4-trust-persist-watch.service itself orders After=sysman.service.
        wpath_tmp="${TMPWORK}/c4-trust-persist-watch.path"
        wseen="${TMPWORK}/wseen.txt"
        : > "$wseen"
        {
            cat <<EOF
[Unit]
Description=Watch Control4 trust anchor bundles and SSH config for overwrites
After=c4-trust-persist.service

[Path]
EOF
            add_watch_path "/etc/ssh/sshd_config" "$wseen"
            add_watch_path "/etc/ssh/sshd_config.d" "$wseen"
            add_watch_path "${RHOME}/.ssh/authorized_keys" "$wseen"
            while IFS='|' read -r srel traw _rest || [ -n "${srel:-}" ]; do
                srel="$(printf '%s' "${srel:-}" | sed 's/#.*//' | tr -d '[:space:]')"
                [ -n "$srel" ] || continue
                traw="$(printf '%s' "${traw:-}" | sed 's/#.*//' | tr -d '[:space:]')"
                add_watch_path "$traw" "$wseen"
            done < "${STATE_DIR}/targets.conf"
            cat <<EOF
Unit=c4-trust-persist-watch.service

[Install]
WantedBy=paths.target
EOF
        } > "$wpath_tmp"
        atomic_copy "$wpath_tmp" "${UNIT_DIR}/c4-trust-persist-watch.path" 0644

        # Note: .timer units implicitly get Before=timers.target -> basic.target, so do NOT put
        # After=sysman.service here either (watch.service already has After=sysman.service).
        # OnCalendar=hourly fires unconditionally even after a prior oneshot failure (H2).
        wtmr_tmp="${TMPWORK}/c4-trust-persist.timer"
        cat > "$wtmr_tmp" <<EOF
[Unit]
Description=Periodic verification of Control4 local trust anchors and SSH access
After=c4-trust-persist.service

[Timer]
OnBootSec=2m
OnCalendar=hourly
RandomizedDelaySec=2m
Unit=c4-trust-persist-watch.service

[Install]
WantedBy=timers.target
EOF
        atomic_copy "$wtmr_tmp" "${UNIT_DIR}/c4-trust-persist.timer" 0644

        # Re-enable cleanly so any WantedBy target changes remove stale symlinks
        systemctl disable c4-trust-persist.service c4-trust-persist-watch.path c4-trust-persist.timer 2>/dev/null || true
        systemctl daemon-reload
        systemctl enable c4-trust-persist.service c4-trust-persist-watch.path c4-trust-persist.timer
        systemctl restart c4-trust-persist-watch.path c4-trust-persist.timer
        echo "Installed and enabled systemd boot service, live path watcher, and hourly safety timer."
    else
        disable_watch_units
        systemctl disable c4-trust-persist.service 2>/dev/null || true
        systemctl daemon-reload
        systemctl enable c4-trust-persist.service
        echo "Installed and enabled systemd boot service (watcher/timer disabled via --no-watch)."
    fi
else
    echo "WARNING: systemd is not active as PID 1 on this controller — boot service and watcher were NOT installed." >&2
    echo "WARNING: On SysVinit OS 3.x controllers, invoke '/bin/sh ${STATE_DIR}/c4-trust-persist.sh --state-dir ${STATE_DIR} --no-reload --quiet' from /etc/init.d or rc.local." >&2
fi

echo ""
echo "Installation complete. Summary:"
print_pem_fps "${STATE_DIR}/certs/ca.pem" "CA cert FP"
if [ -f "${STATE_DIR}/certs/api.pem" ]; then
    print_pem_fps "${STATE_DIR}/certs/api.pem" "API cert FP"
fi
if [ -f "${STATE_DIR}/authorized_keys" ]; then
    echo "  SSH keys     : $(count_valid_ak "${STATE_DIR}/authorized_keys")"
fi
echo "  Check cmd    : /bin/sh ${STATE_DIR}/c4-trust-persist.sh --state-dir ${STATE_DIR} --check"
echo "  Uninstall    : /bin/sh ${STATE_DIR}/install.sh --state-dir ${STATE_DIR} --uninstall"
