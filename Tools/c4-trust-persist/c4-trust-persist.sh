#!/bin/sh
# c4-trust-persist.sh — Idempotent persistence of local Control4 trust anchors and SSH access.
#
# Designed to survive Control4 apt OS upgrades (where ca-certs / mqtt-certs / openssh-sshd
# ship non-conffile packaged files and overwrite local modifications) and silent Patchman
# certificate rotations (such as C4_Replace_Cert_Patch.755444 overwriting api.pem) WITHOUT
# blocking legitimate Control4 updates or overwriting newly rotated official certificates.
#
# Pure POSIX /bin/sh + awk + openssl (compatible with BusyBox ash, dash, bash, GNU, BSD).
#
# Usage:
#   c4-trust-persist.sh [OPTIONS]
#
# Options:
#   --check               Check for drift without modifying anything (exit 0=ok, 2=drift, 1=error)
#   --dry-run             Show what would be changed without writing files or reloading services
#   --reload              Reload/restart affected daemons for any target that was modified
#   --no-reload           Do not reload daemons (default; use at boot before sysman starts)
#   --from-apt            Indicate invocation from DPkg::Post-Invoke (flush deferred reloads)
#   --delay N             Sleep N seconds before acquiring lock (debounce for path watcher)
#   --state-dir DIR       State directory (default: /mnt/internal/c4-trust-persist)
#   --root DIR            Alternate root prefix for sandbox testing (implies --no-reload; rejects /)
#   --sshd-bin PATH       Path to sshd binary for config validation (default: /usr/sbin/sshd)
#   --reload-log FILE     Record daemon names that would be reloaded (for testing)
#   --skip-ssh            Skip sshd_config and authorized_keys checks
#   --quiet               Log only changes, warnings, and errors to stdout
#   --version             Print version and exit
#   -h, --help            Show this help
#
# Exit codes:
#   0  All targets already valid or successfully restored
#   1  One or more errors occurred (affected targets left untouched — fail-closed)
#   2  Drift detected (only returned in --check mode)

set -u
LC_ALL=C
export LC_ALL
umask 022

VERSION="1.2.3"

MODE="apply"         # apply | check | dry-run
DO_RELOAD=0
FROM_APT=0
DELAY_SEC=0
STATE_DIR="/mnt/internal/c4-trust-persist"
SANDBOX=0
ROOT_DIR=""
REAL_ROOT=""
SSHD_BIN="/usr/sbin/sshd"
RELOAD_LOG=""
SKIP_SSH=0
QUIET=0

CHANGED_ANY=0
DRIFT_ANY=0
ERROR_ANY=0
SERVICES_TO_RELOAD=""
WORKDIR=""
ACTIVE_TMP=""
LOCK_MKDIR=""
LOCK_FD_OPEN=0

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
}

log_msg() {
    lvl="$1"
    shift
    msg="$(printf '%s' "$*" | tr '\r\n' '  ')"
    ts="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'unknown-time')"

    if [ "$QUIET" -eq 0 ] || [ "$lvl" != "INFO" ]; then
        printf '%s [%s] %s\n' "$ts" "$lvl" "$msg"
    fi

    # Write to syslog and bounded history log only on real (non-sandbox, apply) non-INFO actions
    if [ "$SANDBOX" -eq 0 ] && [ "$MODE" = "apply" ] && [ "$lvl" != "INFO" ]; then
        if command -v logger >/dev/null 2>&1; then
            logger -t c4-trust-persist "[$lvl] $msg" 2>/dev/null 9>&- || true
        fi
        hlog="${STATE_DIR}/history.log"
        if [ -d "$STATE_DIR" ] && [ -w "$STATE_DIR" ] && [ ! -L "$hlog" ]; then
            printf '%s [%s] %s\n' "$ts" "$lvl" "$msg" >> "$hlog" 2>/dev/null || true
            lcnt="$(wc -l < "$hlog" 2>/dev/null | tr -d '[:space:]')"
            case "$lcnt" in
                ''|*[!0-9]*) ;;
                *)
                    if [ "$lcnt" -gt 500 ]; then
                        htmp="${hlog}.tmp.$$"
                        tail -n 250 "$hlog" > "$htmp" 2>/dev/null && mv -f "$htmp" "$hlog" 2>/dev/null || rm -f "$htmp"
                    fi
                    ;;
            esac
        fi
    fi
}

cleanup() {
    if [ -n "$ACTIVE_TMP" ] && [ -e "$ACTIVE_TMP" ]; then
        rm -f "$ACTIVE_TMP" 2>/dev/null || true
        ACTIVE_TMP=""
    fi
    if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
        rm -rf "$WORKDIR" 2>/dev/null || true
        WORKDIR=""
    fi
    if [ -n "$LOCK_MKDIR" ] && [ -d "$LOCK_MKDIR" ]; then
        rm -rf "$LOCK_MKDIR" 2>/dev/null || true
        LOCK_MKDIR=""
    fi
    if [ "$LOCK_FD_OPEN" -eq 1 ]; then
        command exec 9>&- 2>/dev/null || true
        LOCK_FD_OPEN=0
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# Portable mode/owner/mtime queries following symlinks (BusyBox/GNU -c, BSD/macOS -f)
get_file_mode() {
    stat -L -c '%a' "$1" 2>/dev/null || stat -L -f '%Lp' "$1" 2>/dev/null || echo ""
}

get_file_uid_gid() {
    stat -L -c '%u:%g' "$1" 2>/dev/null || stat -L -f '%u:%g' "$1" 2>/dev/null || echo ""
}

get_file_uid() {
    stat -L -c '%u' "$1" 2>/dev/null || stat -L -f '%u' "$1" 2>/dev/null || echo ""
}

get_file_mtime() {
    stat -c '%Y' "$1" 2>/dev/null || stat -f '%m' "$1" 2>/dev/null || echo ""
}

is_world_writable() {
    case "$1" in
        *[2367]) return 0 ;;
        *)       return 1 ;;
    esac
}

is_go_writable() {
    case "$1" in
        *[2367]|*[2367][0-7]) return 0 ;;
        *)                    return 1 ;;
    esac
}

is_owner_readable() {
    case "$1" in
        [4567][0-7][0-7]|[0-7][4567][0-7][0-7]) return 0 ;;
        *)                                     return 1 ;;
    esac
}

# Portable canonical path resolution (fails if path/symlink cannot be resolved)
canon_path() {
    p="$1"
    if command -v readlink >/dev/null 2>&1; then
        out="$(readlink -f "$p" 2>/dev/null)" && [ -n "$out" ] && { printf '%s' "$out"; return 0; }
    fi
    if [ -d "$p" ]; then
        (CDPATH='' cd -P -- "$p" 2>/dev/null && pwd -P) && return 0
    elif [ -e "$p" ] && [ ! -L "$p" ]; then
        d="$(dirname -- "$p")"
        b="$(basename -- "$p")"
        rd="$(CDPATH='' cd -P -- "$d" 2>/dev/null && pwd -P)" && { printf '%s/%s' "$rd" "$b"; return 0; }
    elif [ -L "$p" ] && command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$p" 2>/dev/null && return 0
    fi
    return 1
}

# Resolve path (even when leaf or parent dirs do not exist yet!) and enforce --root containment (C2, H3, H8).
# Returns 0 with resolved path on stdout, 1 if unresolvable, 2 if escapes REAL_ROOT.
resolve_path_safe() {
    p="$1"
    cur="$p"
    tail_parts=""
    while [ ! -e "$cur" ]; do
        # Reject dangling symlink explicitly (caller checks [ -L ] if skip desired)
        [ ! -L "$cur" ] || return 1
        parent="$(dirname -- "$cur")"
        base="$(basename -- "$cur")"
        [ "$parent" != "$cur" ] || return 1
        if [ -z "$tail_parts" ]; then
            tail_parts="$base"
        else
            tail_parts="${base}/${tail_parts}"
        fi
        cur="$parent"
    done
    rcur="$(canon_path "$cur")" || return 1
    if [ -n "$tail_parts" ]; then
        resolved="${rcur%/}/${tail_parts}"
    else
        resolved="$rcur"
    fi
    if [ "$SANDBOX" -eq 1 ]; then
        case "$resolved" in
            "${REAL_ROOT}"|"${REAL_ROOT}/"*) ;;
            *) return 2 ;;
        esac
    fi
    printf '%s' "$resolved"
    return 0
}

rpath() {
    if [ "$SANDBOX" -eq 0 ]; then
        printf '%s' "$1"
    else
        printf '%s%s' "$ROOT_DIR" "$1"
    fi
}

# Record comma-separated service tokens without mutating IFS, globbing, or caller vars (M4)
queue_services() {
    _qs_rem="$1"
    while [ -n "$_qs_rem" ]; do
        case "$_qs_rem" in
            *,*) _qs_svc="${_qs_rem%%,*}"; _qs_rem="${_qs_rem#*,}" ;;
            *)   _qs_svc="$_qs_rem"; _qs_rem="" ;;
        esac
        _qs_svc="$(printf '%s' "$_qs_svc" | tr -d '[:space:]')"
        [ -n "$_qs_svc" ] || continue
        case ",${SERVICES_TO_RELOAD}," in
            *",${_qs_svc},"*) ;;
            *)
                if [ -z "$SERVICES_TO_RELOAD" ]; then
                    SERVICES_TO_RELOAD="$_qs_svc"
                else
                    SERVICES_TO_RELOAD="${SERVICES_TO_RELOAD},${_qs_svc}"
                fi
                ;;
        esac
    done
}

# Sleep ~0.1s (POSIX fallback to 1s; prints increment in tenths of a second)
sleep_tenth() {
    if sleep 0.1 2>/dev/null; then
        printf '1'
    else
        sleep 1
        printf '10'
    fi
}

# Acquire exclusive lock:
#  - Uses non-blocking `flock -n 9` (works on BOTH util-linux AND BusyBox flock; no -w!) (C1)
#  - Uses `command exec` so redirect failures never abort dash/BusyBox ash (H7)
#  - Falls back to atomic `mkdir` lock with dead-PID + age staleness & atomic mv retire (M8)
#  - In read-only --check mode, proceeds without failing if no lock dir is writable (L5)
acquire_lock() {
    if [ "$SANDBOX" -eq 1 ]; then
        lock_base="${ROOT_DIR}/.c4-trust-persist"
    elif [ -d /run ] && [ -w /run ]; then
        lock_base="/run/c4-trust-persist"
    elif [ -d "$STATE_DIR" ] && [ -w "$STATE_DIR" ]; then
        lock_base="${STATE_DIR}/.c4-trust-persist"
    else
        if [ "$MODE" = "check" ]; then
            return 0
        fi
        log_msg WARN "no writable private lock directory available"
        return 1
    fi

    # Try flock -n (portable to BusyBox flock as well as util-linux flock)
    if command -v flock >/dev/null 2>&1; then
        lockfile="${lock_base}.lock"
        [ ! -L "$lockfile" ] || { log_msg ERROR "refusing symlink lockfile $lockfile"; return 1; }
        if command exec 9>"$lockfile" 2>/dev/null; then
            LOCK_FD_OPEN=1
            waited=0
            flock_unsupported=0
            while :; do
                ferr="$(flock -n 9 2>&1)" && return 0
                # If flock rejected -n or FD mode, close FD and fall through to mkdir lock
                case "$ferr" in
                    *[Uu]nrecognized*|*[Ii]nvalid\ option*|*[Uu]sage:*)
                        flock_unsupported=1
                        break
                        ;;
                esac
                waited=$((waited + $(sleep_tenth)))
                if [ "$waited" -ge 200 ]; then
                    log_msg WARN "timed out waiting for flock $lockfile"
                    return 1
                fi
            done
            if [ "$flock_unsupported" -eq 1 ]; then
                command exec 9>&- 2>/dev/null || true
                LOCK_FD_OPEN=0
            fi
        fi
    fi

    # Atomic mkdir lock fallback (dead-PID + 120s missing-PID age expiry + atomic mv retire)
    lockdir="${lock_base}.lock.d"
    waited=0
    while ! mkdir "$lockdir" 2>/dev/null; do
        stale=0
        if [ -f "${lockdir}/pid" ]; then
            lpid="$(head -n 1 "${lockdir}/pid" 2>/dev/null | tr -d '[:space:]')"
            case "$lpid" in
                ''|*[!0-9]*) ;;
                *)
                    if ! kill -0 "$lpid" 2>/dev/null; then
                        stale=1
                    fi
                    ;;
            esac
        fi
        # Age-based staleness handles SIGKILL between mkdir and writing pid (M8)
        if [ "$stale" -eq 0 ] && [ -d "$lockdir" ]; then
            lm="$(get_file_mtime "$lockdir")"
            now="$(date '+%s' 2>/dev/null || echo '')"
            case "${lm}:${now}" in
                [0-9]*:[0-9]*)
                    if [ "$((now - lm))" -gt 120 ]; then
                        stale=1
                    fi
                    ;;
            esac
        fi
        if [ "$stale" -eq 1 ]; then
            # Atomic rename before removal so two waiters never delete a newly acquired live lock
            mv "$lockdir" "${lockdir}.stale.$$" 2>/dev/null && rm -rf "${lockdir}.stale.$$" 2>/dev/null || true
            continue
        fi
        waited=$((waited + $(sleep_tenth)))
        if [ "$waited" -ge 200 ]; then
            log_msg WARN "timed out waiting for mkdir lock $lockdir"
            return 1
        fi
    done
    LOCK_MKDIR="$lockdir"
    printf '%s\n' "$$" > "${lockdir}/pid" 2>/dev/null || true
    return 0
}

# Fail-safe trailing newline check using raw binary byte compare (BusyBox-safe, NUL-safe)
file_needs_newline() {
    f="$1"
    [ -s "$f" ] || return 1
    if tail -c 1 "$f" 2>/dev/null | cmp -s - "${WORKDIR}/nl.bin" 2>/dev/null; then
        return 1
    fi
    return 0
}

# Split PEM file $1 into individual cert files in directory $2 (cert_0001.pem, ...).
# Supports CERTIFICATE, TRUSTED CERTIFICATE, X509 CERTIFICATE; strips leading/trailing horizontal
# whitespace so indented PEMs parse cleanly in OpenSSL 3.x (M3, M5).
# Prints "<SHA256_FINGERPRINT> <filepath>" per valid X.509 cert; returns non-zero on error.
split_and_fingerprint_pem() {
    pem_file="$1"
    out_dir="$2"
    rm -rf "$out_dir"
    mkdir -p "$out_dir" || return 1

    awk -v dir="$out_dir" '
        {
            sub(/\r$/, "")
            sub(/^[ \t]+/, "")
            sub(/[ \t]+$/, "")
        }
        /^-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----$/ {
            if (in_cert) exit 3
            in_cert = 1
            n++
            fname = sprintf("%s/cert_%04d.pem", dir, n)
            print > fname
            next
        }
        /^-----END (TRUSTED |X509 )?CERTIFICATE-----$/ {
            if (!in_cert) exit 4
            print > fname
            close(fname)
            in_cert = 0
            next
        }
        in_cert {
            if ($0 != "") print > fname
        }
        END {
            if (in_cert) exit 2
        }
    ' "$pem_file" || return 1

    for cf in "$out_dir"/cert_*.pem; do
        [ -e "$cf" ] || break
        fp="$(openssl x509 -in "$cf" -noout -fingerprint -sha256 2>/dev/null 9>&- | sed 's/^[^=]*=//' | tr '[:lower:]' '[:upper:]' | tr -d '[:space:]')"
        # Strict 95-char SHA-256 hex+colon format check (L4)
        case "$fp" in
            *[!0-9A-F:]*) return 1 ;;
            [0-9A-F][0-9A-F]:*)
                [ "${#fp}" -eq 95 ] || return 1
                ;;
            *) return 1 ;;
        esac
        printf '%s %s\n' "$fp" "$cf"
    done
    return 0
}

# Atomic replacement of $dst with $tmp; chown BEFORE chmod (L5), optional snapshot TOCTOU check (M9)
atomic_install() {
    tmp="$1"
    dst="$2"
    mode="$3"
    owner="$4"
    orig_snap="${5:-}"

    if [ -n "$owner" ] && [ "$(id -u)" -eq 0 ] && [ "$SANDBOX" -eq 0 ]; then
        chown "$owner" "$tmp" 2>/dev/null || {
            log_msg ERROR "chown $owner failed on temp file for $dst"
            rm -f "$tmp"; ACTIVE_TMP=""
            return 1
        }
    fi
    if [ -n "$mode" ]; then
        chmod "$mode" "$tmp" 2>/dev/null || {
            log_msg ERROR "chmod $mode failed on temp file for $dst"
            rm -f "$tmp"; ACTIVE_TMP=""
            return 1
        }
    fi
    # Guard against concurrent writer rotating target while we were validating (M9)
    if [ -n "$orig_snap" ] && [ -f "$dst" ]; then
        if ! cmp -s "$dst" "$orig_snap"; then
            log_msg WARN "target $dst changed concurrently during validation — aborting to avoid clobbering; next pass will merge"
            rm -f "$tmp"; ACTIVE_TMP=""
            return 1
        fi
    fi
    mv -f "$tmp" "$dst" 2>/dev/null || {
        log_msg ERROR "atomic mv failed for $dst"
        rm -f "$tmp"; ACTIVE_TMP=""
        return 1
    }
    ACTIVE_TMP=""
    return 0
}

# Check and restore a single certificate bundle; prints nothing to caller vars except globals.
# Returns: 0=ok/skipped/restored, 1=error. Sets TARGET_EXISTED=1 if target existed.
TARGET_EXISTED=0
ensure_cert_target() {
    src_rel="$1"
    tgt_raw="$2"
    def_mode="$3"
    def_owner="$4"
    reload_svcs="$5"
    TARGET_EXISTED=0

    case "$src_rel" in
        /*) src="$src_rel" ;;
        *)  src="${STATE_DIR}/${src_rel}" ;;
    esac
    tgt="$(rpath "$tgt_raw")"

    if [ ! -e "$tgt" ]; then
        if [ -L "$tgt" ]; then
            log_msg INFO "skip cert $tgt_raw (dangling symlink)"
        else
            log_msg INFO "skip cert $tgt_raw (not present)"
        fi
        return 0
    fi
    real_tgt="$(resolve_path_safe "$tgt")"
    rc=$?
    if [ "$rc" -eq 2 ]; then
        log_msg ERROR "refusing cert $tgt_raw: symlink escapes --root sandbox"
        ERROR_ANY=1
        return 1
    elif [ "$rc" -ne 0 ] || [ -z "$real_tgt" ]; then
        log_msg ERROR "refusing cert $tgt_raw: unable to resolve symlink"
        ERROR_ANY=1
        return 1
    fi

    if [ ! -f "$real_tgt" ]; then
        log_msg WARN "skip cert $tgt_raw (not a regular file)"
        return 0
    fi
    TARGET_EXISTED=1

    # If an earlier symlink-aliased row already updated this exact file, still queue this row's reloads (M6)
    already_modified=0
    if [ -f "${WORKDIR}/modified_real.txt" ] && grep -Fqx -- "$real_tgt" "${WORKDIR}/modified_real.txt"; then
        already_modified=1
        queue_services "$reload_svcs"
    fi

    if [ ! -s "$real_tgt" ]; then
        log_msg WARN "skip cert $tgt_raw (0 bytes — possible mid-write; refusing to overwrite)"
        ERROR_ANY=1
        return 1
    fi

    # Snapshot once (single-read + pre-rename TOCTOU check) (M8, M9)
    tgt_snap="${WORKDIR}/tgt_snap.pem"
    if ! cat "$real_tgt" > "$tgt_snap"; then
        log_msg ERROR "failed reading $tgt_raw"
        ERROR_ANY=1
        return 1
    fi

    if [ ! -s "$src" ]; then
        log_msg ERROR "source cert missing or empty: $src (leaving $tgt_raw untouched)"
        ERROR_ANY=1
        return 1
    fi

    src_dir="${WORKDIR}/src_certs"
    tgt_dir="${WORKDIR}/tgt_certs"
    src_list="${WORKDIR}/src_fps.txt"
    tgt_list="${WORKDIR}/tgt_fps.txt"

    if ! split_and_fingerprint_pem "$src" "$src_dir" > "$src_list"; then
        log_msg ERROR "source cert failed X.509 validation: $src (leaving $tgt_raw untouched)"
        ERROR_ANY=1
        return 1
    fi
    src_count="$(wc -l < "$src_list" | tr -d '[:space:]')"
    if [ "$src_count" -lt 1 ]; then
        log_msg ERROR "source cert contains 0 valid certificates: $src"
        ERROR_ANY=1
        return 1
    fi

    if ! split_and_fingerprint_pem "$tgt_snap" "$tgt_dir" > "$tgt_list"; then
        log_msg ERROR "target bundle failed X.509 validation: $tgt_raw (refusing to modify)"
        ERROR_ANY=1
        return 1
    fi
    old_count="$(wc -l < "$tgt_list" | tr -d '[:space:]')"
    if [ "$old_count" -lt 1 ]; then
        log_msg WARN "target bundle contains 0 valid certificates: $tgt_raw (refusing to modify)"
        ERROR_ANY=1
        return 1
    fi

    # Clock-sanity check: if EVERY cert in the official target bundle also appears expired,
    # the system clock is almost certainly bogus/far-future (pre-NTP) — do not skip restoring (H8).
    clock_suspect=1
    while read -r _tfp tcf; do
        [ -n "$tcf" ] || continue
        if openssl x509 -in "$tcf" -noout -checkend 86401 >/dev/null 2>&1 9>&-; then
            clock_suspect=0
            break
        fi
    done < "$tgt_list"
    if [ "$clock_suspect" -eq 1 ]; then
        log_msg WARN "all $old_count cert(s) in $tgt_raw appear expired — system clock may be wrong/pre-NTP; ignoring expiry guard"
    fi

    # Collect unique missing source certs; warn proactively on expiry even when already present (H8, M2, M3)
    missing_list="${WORKDIR}/missing.txt"
    seen_src="${WORKDIR}/seen_src.txt"
    : > "$missing_list"
    : > "$seen_src"
    skipped_expired=0

    is_clientca=0
    case "$tgt_raw" in
        */clientca-prod.pem|*/clientca.pem|*/clientca-dev.pem) is_clientca=1 ;;
    esac

    while read -r fp cf; do
        [ -n "$fp" ] || continue
        grep -Fqx -- "$fp" "$seen_src" && continue
        printf '%s\n' "$fp" >> "$seen_src"

        cert_expired=0
        if [ "$clock_suspect" -eq 0 ]; then
            if ! openssl x509 -in "$cf" -noout -checkend 86401 >/dev/null 2>&1 9>&-; then
                cert_expired=1
            elif ! openssl x509 -in "$cf" -noout -checkend 2592000 >/dev/null 2>&1 9>&-; then
                log_msg WARN "custom cert $fp for $tgt_raw expires within 30 days — regenerate soon"
            fi
        fi

        if grep -q -- "^${fp} " "$tgt_list"; then
            if [ "$cert_expired" -eq 1 ]; then
                log_msg WARN "custom cert $fp in $tgt_raw is expired (or <24h left) — regenerate cert!"
            fi
            continue
        fi

        if [ "$cert_expired" -eq 1 ]; then
            if [ "$is_clientca" -eq 1 ]; then
                log_msg WARN "custom cert $fp is expired (or <24h left) — skipping append to $tgt_raw to avoid check_client_pem restart loop; regenerate cert!"
                skipped_expired=1
                ERROR_ANY=1
                continue
            else
                log_msg WARN "custom cert $fp is expired (or <24h left) — still appending to $tgt_raw; regenerate cert!"
            fi
        fi

        printf '%s %s\n' "$fp" "$cf" >> "$missing_list"
    done < "$src_list"

    add_count="$(wc -l < "$missing_list" | tr -d '[:space:]')"
    cur_mode="$(get_file_mode "$real_tgt")"
    cur_owner="$(get_file_uid_gid "$real_tgt")"

    bad_mode=0
    if [ -n "$cur_mode" ] && { is_world_writable "$cur_mode" || [ "$cur_mode" = "0" ] || [ "$cur_mode" = "000" ]; }; then
        bad_mode=1
        log_msg WARN "cert $tgt_raw has unsafe mode $cur_mode (expected $def_mode)"
    fi

    if [ "$add_count" -eq 0 ] && [ "$bad_mode" -eq 0 ]; then
        if [ "$skipped_expired" -eq 1 ]; then
            log_msg ERROR "cert $tgt_raw is MISSING expired custom anchor(s) (see WARN above)"
            return 1
        fi
        if [ "$already_modified" -eq 1 ]; then
            log_msg INFO "ok cert $tgt_raw (symlink alias already restored; queued reloads: ${reload_svcs:-none})"
        else
            log_msg INFO "ok cert $tgt_raw ($old_count certs, custom anchor present)"
        fi
        return 0
    fi

    DRIFT_ANY=1
    if [ "$MODE" = "check" ]; then
        [ "$add_count" -gt 0 ] && log_msg CHANGE "DRIFT cert $tgt_raw: missing $add_count custom cert(s)"
        [ "$bad_mode" -eq 1 ] && log_msg CHANGE "DRIFT cert $tgt_raw: unsafe mode $cur_mode"
        return 0
    fi
    if [ "$MODE" = "dry-run" ]; then
        log_msg CHANGE "DRY-RUN cert $tgt_raw: would append $add_count custom cert(s) (old=$old_count -> new=$((old_count + add_count)), bad_mode=$bad_mode, reload=${reload_svcs:-none})"
        if [ "$add_count" -gt 0 ]; then
            queue_services "$reload_svcs"
            printf '%s\n' "$real_tgt" >> "${WORKDIR}/modified_real.txt"
        fi
        return 0
    fi

    if [ "$add_count" -eq 0 ] && [ "$bad_mode" -eq 1 ]; then
        if chmod "$def_mode" "$real_tgt" 2>/dev/null; then
            CHANGED_ANY=1
            log_msg CHANGE "RESTORED cert mode $tgt_raw: $cur_mode -> $def_mode"
            return 0
        else
            log_msg ERROR "failed fixing mode on $tgt_raw"
            ERROR_ANY=1
            return 1
        fi
    fi

    tgt_parent="$(dirname -- "$real_tgt")"
    tmp="$(mktemp "${tgt_parent}/.c4tp.XXXXXX")" || {
        log_msg ERROR "mktemp failed in $tgt_parent"
        ERROR_ANY=1
        return 1
    }
    ACTIVE_TMP="$tmp"

    if ! cat "$tgt_snap" > "$tmp"; then
        log_msg ERROR "failed copying snapshot for $tgt_raw"
        rm -f "$tmp"; ACTIVE_TMP=""
        ERROR_ANY=1
        return 1
    fi

    while read -r fp cf; do
        [ -n "$fp" ] || continue
        if file_needs_newline "$tmp"; then
            printf '\n' >> "$tmp"
        fi
        # Preserve OpenSSL auxiliary trust attributes if source is TRUSTED CERTIFICATE (L5)
        x509_flag=""
        if head -n 1 "$cf" | grep -Fq -- "BEGIN TRUSTED CERTIFICATE"; then
            x509_flag="-trustout"
        fi
        if ! openssl x509 -in "$cf" $x509_flag >> "$tmp" 2>/dev/null 9>&-; then
            log_msg ERROR "openssl canonicalize failed for $fp"
            rm -f "$tmp"; ACTIVE_TMP=""
            ERROR_ANY=1
            return 1
        fi
    done < "$missing_list"

    ver_dir="${WORKDIR}/ver_certs"
    ver_list="${WORKDIR}/ver_fps.txt"
    if ! split_and_fingerprint_pem "$tmp" "$ver_dir" > "$ver_list"; then
        log_msg ERROR "verification failed for candidate $tgt_raw (keeping original)"
        rm -f "$tmp"; ACTIVE_TMP=""
        ERROR_ANY=1
        return 1
    fi
    new_count="$(wc -l < "$ver_list" | tr -d '[:space:]')"
    expected_count=$((old_count + add_count))
    if [ "$new_count" -ne "$expected_count" ]; then
        log_msg ERROR "cert count mismatch for $tgt_raw: got $new_count expected $expected_count (keeping original)"
        rm -f "$tmp"; ACTIVE_TMP=""
        ERROR_ANY=1
        return 1
    fi
    while read -r fp cf; do
        [ -n "$fp" ] || continue
        if ! grep -q -- "^${fp} " "$ver_list"; then
            log_msg ERROR "verification missing fingerprint $fp in $tgt_raw (keeping original)"
            rm -f "$tmp"; ACTIVE_TMP=""
            ERROR_ANY=1
            return 1
        fi
    done < "$missing_list"

    use_mode="$cur_mode"
    if [ -z "$use_mode" ] || [ "$bad_mode" -eq 1 ]; then
        use_mode="$def_mode"
    fi
    use_owner="$cur_owner"
    [ -n "$use_owner" ] || use_owner="$def_owner"

    if ! atomic_install "$tmp" "$real_tgt" "$use_mode" "$use_owner" "$tgt_snap"; then
        ERROR_ANY=1
        return 1
    fi

    CHANGED_ANY=1
    printf '%s\n' "$real_tgt" >> "${WORKDIR}/modified_real.txt"
    queue_services "$reload_svcs"
    log_msg CHANGE "RESTORED cert $tgt_raw: appended $add_count custom cert(s) ($old_count -> $new_count, mode=$use_mode owner=$use_owner)"
    return 0
}

resolve_root_home() {
    pw="$(rpath /etc/passwd)"
    if [ -r "$pw" ]; then
        rh="$(awk -F: '$1 == "root" { print $6; exit }' "$pw")"
        if [ -n "$rh" ]; then
            printf '%s' "$rh"
            return 0
        fi
    fi
    if [ -d "$(rpath /home/root)" ]; then
        printf '/home/root'
    else
        printf '/root'
    fi
}

# Advisory check on root's login shell in /etc/passwd
check_root_shell() {
    pw="$(rpath /etc/passwd)"
    [ -r "$pw" ] || return 0
    shl="$(awk -F: '$1 == "root" { print $7; exit }' "$pw")"
    case "$shl" in
        */nologin|*/false)
            log_msg WARN "root shell in /etc/passwd is '$shl' — SSH interactive login may be blocked!"
            ;;
    esac
}

# Validate sshd_config with sshd -t and full 5-tuple non-loopback sshd -T (C1, H1, H7, H9)
validate_sshd_config() {
    cfg="$1"
    if [ ! -x "$SSHD_BIN" ]; then
        log_msg ERROR "sshd binary not found at $SSHD_BIN — refusing to trust/modify sshd_config"
        return 1
    fi

    # Ensure OpenSSH privilege separation dir exists during early boot (C1)
    if [ "$SANDBOX" -eq 0 ] && [ "$(id -u)" -eq 0 ] && [ -d /run ] && [ ! -d /var/run/sshd ]; then
        mkdir -p -m 0755 /var/run/sshd 2>/dev/null || true
    fi

    extra_hk_opt=""
    if ! err_out="$("$SSHD_BIN" -t -f "$cfg" 2>&1 9>&-)"; then
        # If running before sshdgenkeys.service generated host keys, test with a throwaway key (H9)
        case "$err_out" in
            *"no hostkeys available"*)
                thk="${WORKDIR}/tmp_test_hostkey"
                if [ ! -f "$thk" ]; then
                    if command -v ssh-keygen >/dev/null 2>&1; then
                        ssh-keygen -q -t ed25519 -N '' -f "$thk" >/dev/null 2>&1 9>&- || true
                    else
                        openssl genpkey -algorithm ED25519 -out "$thk" >/dev/null 2>&1 9>&- || true
                        chmod 0600 "$thk" 2>/dev/null || true
                    fi
                fi
                if [ -s "$thk" ]; then
                    if ! err_out="$("$SSHD_BIN" -t -f "$cfg" -o "HostKey=${thk}" 2>&1 9>&-)"; then
                        log_msg ERROR "sshd -t validation failed: $err_out"
                        return 1
                    fi
                    extra_hk_opt="HostKey=${thk}"
                else
                    log_msg ERROR "sshd -t validation failed: $err_out"
                    return 1
                fi
                ;;
            *)
                log_msg ERROR "sshd -t validation failed: $err_out"
                return 1
                ;;
        esac
    fi

    # Include laddr & lport so Match LocalPort / LocalAddress configs don't fail exit 255 (H1)
    conn_spec="user=root,host=remote.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport=22"
    if [ -n "$extra_hk_opt" ]; then
        eff="$("$SSHD_BIN" -T -f "$cfg" -o "$extra_hk_opt" -C "$conn_spec" 2>&1 9>&-)"
        trc=$?
    else
        eff="$("$SSHD_BIN" -T -f "$cfg" -C "$conn_spec" 2>&1 9>&-)"
        trc=$?
    fi
    if [ "$trc" -ne 0 ]; then
        # Fallback for ancient OpenSSH (<6.9) lacking laddr/lport in -C
        case "$eff" in
            *[Ii]nvalid\ connection*|*[Uu]nknown*laddr*|*[Uu]nknown*lport*)
                conn_spec="user=root,host=remote.invalid,addr=192.0.2.1"
                if [ -n "$extra_hk_opt" ]; then
                    eff="$("$SSHD_BIN" -T -f "$cfg" -o "$extra_hk_opt" -C "$conn_spec" 2>&1 9>&-)" || {
                        log_msg ERROR "sshd -T validation failed: $eff"; return 1
                    }
                else
                    eff="$("$SSHD_BIN" -T -f "$cfg" -C "$conn_spec" 2>&1 9>&-)" || {
                        log_msg ERROR "sshd -T validation failed: $eff"; return 1
                    }
                fi
                ;;
            *)
                log_msg ERROR "sshd -T validation failed: $eff"
                return 1
                ;;
        esac
    fi

    # Evaluate full effective policy in awk (no globbing; checks AllowUsers/DenyUsers/Groups/AuthMethods/ForceCommand/Chroot) (H7)
    rhome="$(resolve_root_home)"
    vmsg="$(printf '%s\n' "$eff" | awk -v rhome="$rhome" '
        function strip_r(s) { sub(/\r$/, "", s); return s }
        function user_pat_matches_remote_root(p,   u, h) {
            if (p ~ /@/) {
                u = p; sub(/@.*/, "", u)
                h = p; sub(/^[^@]*@/, "", h)
                if ((u == "root" || u == "*") && (h == "*" || h == "*.*")) return 1
                return 0
            }
            return (p == "root" || p == "*")
        }
        function user_pat_denies_root(p,   u, h) {
            if (p ~ /@/) {
                u = p; sub(/@.*/, "", u)
                h = p; sub(/^[^@]*@/, "", h)
                if ((u == "root" || u == "*") && (h == "*" || h == "*.*" || h == "!127.0.0.1")) return 1
                return 0
            }
            return (p == "root" || p == "*")
        }
        function grp_matches_root(p) { return (p == "root" || p == "0" || p == "*") }
        BEGIN {
            prl = ""; pub = ""; ak_ok = 0; auth_ok = 1; fc = "none"; chr = "none"
            has_au = 0; au_allow = 0; au_neg = 0
            du_deny = 0; du_neg = 0
            has_ag = 0; ag_allow = 0; ag_neg = 0
            dg_deny = 0; dg_neg = 0
        }
        {
            $0 = strip_r($0)
            key = tolower($1)
            if (key == "permitrootlogin") { prl = tolower($2) }
            else if (key == "pubkeyauthentication") { pub = tolower($2) }
            else if (key == "authorizedkeysfile") {
                for (i = 2; i <= NF; i++) {
                    t = $i; gsub(/^"|"$/, "", t)
                    if (t == ".ssh/authorized_keys" || t == "%h/.ssh/authorized_keys" || t == rhome "/.ssh/authorized_keys") ak_ok = 1
                }
            }
            else if (key == "authenticationmethods") {
                auth_ok = 0
                for (i = 2; i <= NF; i++) {
                    m = tolower($i)
                    if (m == "any" || m == "publickey") auth_ok = 1
                }
            }
            else if (key == "forcecommand") {
                val = $0; sub(/^[^ \t]+[ \t]+/, "", val); fc = tolower(val)
            }
            else if (key == "chrootdirectory") {
                val = $0; sub(/^[^ \t]+[ \t]+/, "", val); chr = tolower(val)
            }
            else if (key == "denyusers") {
                for (i = 2; i <= NF; i++) {
                    p = tolower($i)
                    if (substr(p,1,1) == "!") { if (user_pat_matches_remote_root(substr(p,2))) du_neg = 1 }
                    else if (!du_neg && user_pat_denies_root(p)) { du_deny = 1 }
                }
            }
            else if (key == "allowusers") {
                has_au = 1
                for (i = 2; i <= NF; i++) {
                    p = tolower($i)
                    if (substr(p,1,1) == "!") { if (user_pat_denies_root(substr(p,2))) au_neg = 1 }
                    else if (user_pat_matches_remote_root(p)) { au_allow = 1 }
                }
            }
            else if (key == "denygroups") {
                for (i = 2; i <= NF; i++) {
                    p = tolower($i)
                    if (substr(p,1,1) == "!") { if (grp_matches_root(substr(p,2))) dg_neg = 1 }
                    else if (!dg_neg && grp_matches_root(p)) { dg_deny = 1 }
                }
            }
            else if (key == "allowgroups") {
                has_ag = 1
                for (i = 2; i <= NF; i++) {
                    p = tolower($i)
                    if (substr(p,1,1) == "!") { if (grp_matches_root(substr(p,2))) ag_neg = 1 }
                    else if (grp_matches_root(p)) { ag_allow = 1 }
                }
            }
        }
        END {
            if (prl != "yes" && prl != "prohibit-password" && prl != "without-password") { print "permitrootlogin=" prl; exit 1 }
            if (pub != "yes" && pub != "unbound" && pub != "host-bound") { print "pubkeyauthentication=" pub; exit 1 }
            if (!ak_ok) { print "authorizedkeysfile missing .ssh/authorized_keys"; exit 1 }
            if (!auth_ok) { print "authenticationmethods does not allow standalone publickey"; exit 1 }
            if (fc != "" && fc != "none") { print "forcecommand=" fc; exit 1 }
            if (chr != "" && chr != "none") { print "chrootdirectory=" chr; exit 1 }
            if (du_deny && !du_neg) { print "root blocked by DenyUsers"; exit 1 }
            if (has_au && (!au_allow || au_neg)) { print "root not remotely permitted by AllowUsers"; exit 1 }
            if (dg_deny && !dg_neg) { print "root blocked by DenyGroups"; exit 1 }
            if (has_ag && (!ag_allow || ag_neg)) { print "root not permitted by AllowGroups"; exit 1 }
        }
    ')" || {
        log_msg ERROR "sshd -T effective policy failed: $vmsg"
        return 1
    }
    return 0
}

# Ensure /etc/ssh/sshd_config allows root key login globally BEFORE any Include or Match block (C2, H2, H6, M9)
ensure_sshd_config() {
    tgt_raw="/etc/ssh/sshd_config"
    tgt="$(rpath "$tgt_raw")"
    if [ ! -e "$tgt" ]; then
        log_msg INFO "skip sshd_config $tgt_raw (not present)"
        return 0
    fi
    real_tgt="$(resolve_path_safe "$tgt")"
    rc=$?
    if [ "$rc" -eq 2 ]; then
        log_msg ERROR "refusing sshd_config $tgt_raw: symlink escapes --root sandbox"
        ERROR_ANY=1
        return 1
    elif [ "$rc" -ne 0 ] || [ -z "$real_tgt" ] || [ ! -f "$real_tgt" ]; then
        log_msg ERROR "refusing sshd_config $tgt_raw: not a resolvable regular file"
        ERROR_ANY=1
        return 1
    fi
    if [ ! -s "$real_tgt" ]; then
        log_msg WARN "sshd_config $tgt_raw is 0 bytes (refusing to overwrite; manual review needed)"
        ERROR_ANY=1
        return 1
    fi

    snap="${WORKDIR}/sshd_config.snap"
    cand="${WORKDIR}/sshd_config.cand"
    if ! cat "$real_tgt" > "$snap"; then
        log_msg ERROR "failed reading $tgt_raw"
        ERROR_ANY=1
        return 1
    fi

    rhome="$(resolve_root_home)"
    awk -v rhome="$rhome" '
        function strip_outer_quotes(s) {
            gsub(/^[ \t]+|[ \t]+$/, "", s)
            if (length(s) >= 2 && substr(s,1,1) == "\"" && substr(s,length(s),1) == "\"") {
                return substr(s, 2, length(s) - 2)
            }
            return s
        }
        # Strip inline # comment only outside double quotes
        function strip_comment(s,   i, len, ch, inq, out) {
            inq = 0; out = ""; len = length(s)
            for (i = 1; i <= len; i++) {
                ch = substr(s, i, 1)
                if (ch == "\"") inq = !inq
                else if (ch == "#" && !inq) break
                out = out ch
            }
            gsub(/^[ \t]+|[ \t]+$/, "", out)
            return out
        }
        # Check whether a quote-aware AuthorizedKeysFile value list contains .ssh/authorized_keys (H6)
        function akf_has_default(s,   i, len, ch, inq, tok) {
            len = length(s); i = 1
            while (i <= len) {
                while (i <= len && (substr(s,i,1)==" " || substr(s,i,1)=="\t")) i++
                if (i > len) break
                tok = ""; inq = 0
                while (i <= len) {
                    ch = substr(s, i, 1)
                    if (ch == "\"") { inq = !inq }
                    else if (!inq && (ch == " " || ch == "\t")) { break }
                    else { tok = tok ch }
                    i++
                }
                if (tok == ".ssh/authorized_keys" || tok == "%h/.ssh/authorized_keys" || tok == rhome "/.ssh/authorized_keys") {
                    return 1
                }
            }
            return 0
        }
        BEGIN {
            past_boundary = 0; first_boundary = 0; modified = 0
            seen_prl = 0; seen_pub = 0; seen_akf = 0
            cm_prl = 0; cm_akf = 0
            n = 0
        }
        {
            raw = $0
            clean = raw; sub(/\r$/, "", clean)
            n++; lines[n] = raw

            if (!past_boundary) {
                if (clean ~ /^[ \t]*([Mm][Aa][Tt][Cc][Hh]|[Ii][Nn][Cc][Ll][Uu][Dd][Ee])([ \t]+|[ \t]*=)/) {
                    past_boundary = 1; first_boundary = n; next
                }
                if (!seen_prl && clean ~ /^[ \t]*[Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]([ \t]+|[ \t]*=[ \t]*)/) {
                    seen_prl = 1
                    val = clean
                    sub(/^[ \t]*[Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]([ \t]+|[ \t]*=[ \t]*)/, "", val)
                    val = tolower(strip_outer_quotes(strip_comment(val)))
                    if (val != "yes" && val != "prohibit-password" && val != "without-password") {
                        lines[n] = "PermitRootLogin yes"; modified = 1
                    }
                    next
                }
                if (!seen_pub && clean ~ /^[ \t]*[Pp][Uu][Bb][Kk][Ee][Yy][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]([ \t]+|[ \t]*=[ \t]*)/) {
                    seen_pub = 1
                    val = clean
                    sub(/^[ \t]*[Pp][Uu][Bb][Kk][Ee][Yy][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]([ \t]+|[ \t]*=[ \t]*)/, "", val)
                    val = tolower(strip_outer_quotes(strip_comment(val)))
                    if (val != "yes" && val != "unbound" && val != "host-bound") {
                        lines[n] = "PubkeyAuthentication yes"; modified = 1
                    }
                    next
                }
                if (!seen_akf && clean ~ /^[ \t]*[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Ee][Dd][Kk][Ee][Yy][Ss][Ff][Ii][Ll][Ee]([ \t]+|[ \t]*=[ \t]*)/) {
                    seen_akf = 1
                    raw_val = clean
                    sub(/^[ \t]*[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Ee][Dd][Kk][Ee][Yy][Ss][Ff][Ii][Ll][Ee]([ \t]+|[ \t]*=[ \t]*)/, "", raw_val)
                    raw_val = strip_comment(raw_val)
                    if (!akf_has_default(raw_val)) {
                        low = tolower(strip_outer_quotes(raw_val))
                        if (low == "none" || low == "") {
                            lines[n] = "AuthorizedKeysFile\t.ssh/authorized_keys"
                        } else {
                            # Preserve original quoted tokens verbatim! (H6)
                            lines[n] = "AuthorizedKeysFile\t.ssh/authorized_keys " raw_val
                        }
                        modified = 1
                    }
                    next
                }
                if (!cm_prl && clean ~ /^[ \t]*#[ \t]*[Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]([ \t]+|[ \t]*=)/) cm_prl = n
                if (!cm_akf && clean ~ /^[ \t]*#[ \t]*[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Ee][Dd][Kk][Ee][Yy][Ss][Ff][Ii][Ll][Ee]([ \t]+|[ \t]*=)/) cm_akf = n
            }
        }
        END {
            ins_prl = 0; ins_akf = 0; ins_pub = 0
            if (!seen_prl) {
                if (cm_prl > 0) { lines[cm_prl] = "PermitRootLogin yes"; modified = 1 }
                else { ins_prl = 1; modified = 1 }
            }
            if (!seen_akf) {
                if (cm_akf > 0) { lines[cm_akf] = "AuthorizedKeysFile\t.ssh/authorized_keys"; modified = 1 }
                else { ins_akf = 1; modified = 1 }
            }
            if (!seen_pub && first_boundary > 0 && lines[first_boundary] ~ /^[ \t]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee]/) {
                ins_pub = 1; modified = 1
            }
            if (!modified) exit 10
            for (i = 1; i <= n; i++) {
                if (i == first_boundary) {
                    if (ins_prl) print "PermitRootLogin yes"
                    if (ins_pub) print "PubkeyAuthentication yes"
                    if (ins_akf) print "AuthorizedKeysFile\t.ssh/authorized_keys"
                }
                print lines[i]
            }
            if (first_boundary == 0) {
                if (ins_prl) print "PermitRootLogin yes"
                if (ins_akf) print "AuthorizedKeysFile\t.ssh/authorized_keys"
            }
        }
    ' "$snap" > "$cand"
    arc=$?
    if [ "$arc" -ne 0 ] && [ "$arc" -ne 10 ]; then
        log_msg ERROR "awk failed processing $tgt_raw"
        ERROR_ANY=1
        return 1
    fi

    # Exit 10 from awk means no directive changed (avoids false drift on missing trailing newline) (L5)
    if [ "$arc" -eq 10 ] || cmp -s "$snap" "$cand"; then
        if ! validate_sshd_config "$real_tgt"; then
            log_msg ERROR "sshd_config $tgt_raw effective policy denies root pubkey access (check Match/Include/DenyUsers/AllowUsers/AuthMethods/ForceCommand)"
            ERROR_ANY=1
            return 1
        fi
        cur_mode="$(get_file_mode "$real_tgt")"
        if [ -n "$cur_mode" ] && is_world_writable "$cur_mode"; then
            DRIFT_ANY=1
            if [ "$MODE" = "apply" ]; then
                chmod 0640 "$real_tgt" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED sshd_config mode: $cur_mode -> 0640"; } || { ERROR_ANY=1; return 1; }
            else
                log_msg CHANGE "DRIFT/DRY-RUN sshd_config $tgt_raw: unsafe mode $cur_mode"
            fi
            return 0
        fi
        log_msg INFO "ok sshd_config $tgt_raw (no changes needed)"
        return 0
    fi

    DRIFT_ANY=1
    if [ "$MODE" = "check" ]; then
        log_msg CHANGE "DRIFT sshd_config $tgt_raw: root key-auth settings altered"
        return 0
    fi

    if ! validate_sshd_config "$cand"; then
        log_msg ERROR "refusing to replace $tgt_raw after validation failure"
        ERROR_ANY=1
        return 1
    fi

    if [ "$MODE" = "dry-run" ]; then
        log_msg CHANGE "DRY-RUN sshd_config $tgt_raw: validated OK, would apply:"
        diff -u "$snap" "$cand" 2>/dev/null | head -n 30 || true
        queue_services "sshd"
        return 0
    fi

    tgt_parent="$(dirname -- "$real_tgt")"
    tmp="$(mktemp "${tgt_parent}/.c4tp.XXXXXX")" || {
        log_msg ERROR "mktemp failed in $tgt_parent"
        ERROR_ANY=1
        return 1
    }
    ACTIVE_TMP="$tmp"
    if ! cat "$cand" > "$tmp"; then
        rm -f "$tmp"; ACTIVE_TMP=""
        ERROR_ANY=1
        return 1
    fi

    cur_mode="$(get_file_mode "$real_tgt")"
    cur_owner="$(get_file_uid_gid "$real_tgt")"
    if [ -z "$cur_mode" ] || is_world_writable "$cur_mode"; then cur_mode="0640"; fi
    [ -n "$cur_owner" ] || cur_owner="0:0"

    if ! atomic_install "$tmp" "$real_tgt" "$cur_mode" "$cur_owner" "$snap"; then
        ERROR_ANY=1
        return 1
    fi

    CHANGED_ANY=1
    queue_services "sshd"
    log_msg CHANGE "RESTORED sshd_config $tgt_raw (validated with sshd -t and sshd -T, mode=$cur_mode owner=$cur_owner)"
    return 0
}

# Parse SSH authorized_keys lines handling quoted option prefixes (H3, M7).
# Prints: "<options>|<keytype>:<base64blob>\t<full_cleaned_line>"
# Including normalized options ensures command="/bin/false" or expiry-time="..." neutralization
# does NOT falsely satisfy an unrestricted saved key (M7).
extract_ak_entries() {
    awk '
        {
            line = $0
            sub(/\r$/, "", line)
            s = line
            sub(/^[ \t]+/, "", s)
            if (s == "" || substr(s, 1, 1) == "#") next

            ntok = 0; len = length(s); i = 1
            while (i <= len) {
                while (i <= len && (substr(s,i,1)==" " || substr(s,i,1)=="\t")) i++
                if (i > len) break
                tok = ""; inq = 0
                while (i <= len) {
                    ch = substr(s, i, 1)
                    if (inq) {
                        tok = tok ch
                        if (ch == "\\" && i < len) { i++; tok = tok substr(s, i, 1) }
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
                kt = toks[k]; kb = toks[k + 1]
                if (kt ~ /^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/ &&
                    length(kb) >= 20 && kb ~ /^[A-Za-z0-9+\/]+=*$/) {
                    opts = (k == 2) ? toks[1] : ""
                    printf "%s|%s:%s\t%s\n", opts, kt, kb, line
                    break
                }
            }
        }
    ' "$1"
}

# Ensure all saved SSH public keys are present and StrictModes-compliant across ~, ~/.ssh, authorized_keys (C2, H3, H4, H5, M7, M9)
ensure_authorized_keys() {
    src="${STATE_DIR}/authorized_keys"
    if [ ! -s "$src" ]; then
        log_msg INFO "skip authorized_keys (no saved keys at $src)"
        return 0
    fi

    rhome_raw="$(resolve_root_home)"
    ssh_dir_raw="${rhome_raw}/.ssh"
    tgt_raw="${ssh_dir_raw}/authorized_keys"
    rhome="$(rpath "$rhome_raw")"
    ssh_dir="$(rpath "$ssh_dir_raw")"
    tgt="$(rpath "$tgt_raw")"

    src_parsed="${WORKDIR}/src_ak.tsv"
    extract_ak_entries "$src" > "$src_parsed"
    if [ ! -s "$src_parsed" ]; then
        log_msg ERROR "saved authorized_keys has 0 valid SSH public keys: $src"
        ERROR_ANY=1
        return 1
    fi

    # Unconditionally resolve ancestors for ~, ~/.ssh, AND authorized_keys BEFORE any mkdir/chmod/write (H3)
    real_rhome="$(resolve_path_safe "$rhome")"
    rc=$?
    if [ "$rc" -eq 2 ]; then
        log_msg ERROR "refusing authorized_keys: root home $rhome_raw escapes --root sandbox"
        ERROR_ANY=1; return 1
    elif [ "$rc" -ne 0 ] || [ -z "$real_rhome" ]; then
        log_msg ERROR "refusing authorized_keys: cannot resolve root home $rhome_raw"
        ERROR_ANY=1; return 1
    fi

    real_ssh_dir="$(resolve_path_safe "$ssh_dir")"
    rc=$?
    if [ "$rc" -eq 2 ]; then
        log_msg ERROR "refusing authorized_keys: $ssh_dir_raw escapes --root sandbox"
        ERROR_ANY=1; return 1
    elif [ "$rc" -ne 0 ] || [ -z "$real_ssh_dir" ]; then
        log_msg ERROR "refusing authorized_keys: cannot resolve $ssh_dir_raw (dangling symlink?)"
        ERROR_ANY=1; return 1
    fi
    if [ -e "$real_ssh_dir" ] && [ ! -d "$real_ssh_dir" ]; then
        log_msg ERROR "refusing authorized_keys: $ssh_dir_raw exists and is not a directory"
        ERROR_ANY=1; return 1
    fi

    real_tgt="$(resolve_path_safe "$tgt")"
    rc=$?
    if [ "$rc" -eq 2 ]; then
        log_msg ERROR "refusing authorized_keys $tgt_raw: symlink escapes --root sandbox"
        ERROR_ANY=1; return 1
    elif [ "$rc" -ne 0 ] || [ -z "$real_tgt" ]; then
        log_msg ERROR "refusing authorized_keys $tgt_raw: cannot resolve symlink (dangling?)"
        ERROR_ANY=1; return 1
    fi
    # Reject directories, FIFOs, sockets, devices (H4)
    if [ -e "$real_tgt" ] && [ ! -f "$real_tgt" ]; then
        log_msg ERROR "refusing authorized_keys $tgt_raw: exists and is not a regular file"
        ERROR_ANY=1; return 1
    fi

    # Snapshot existing file once (M9)
    ak_snap="${WORKDIR}/ak.snap"
    has_snap=0
    exist_toks="${WORKDIR}/exist_ak_toks.txt"
    : > "$exist_toks"
    if [ -f "$real_tgt" ]; then
        cat "$real_tgt" > "$ak_snap" || { log_msg ERROR "failed reading $tgt_raw"; ERROR_ANY=1; return 1; }
        has_snap=1
        if [ -s "$ak_snap" ]; then
            extract_ak_entries "$ak_snap" | awk -F'\t' '{print $1}' > "$exist_toks"
        fi
    fi

    missing_keys="${WORKDIR}/missing_ak.txt"
    missing_toks="${WORKDIR}/missing_ak_toks.txt"
    : > "$missing_keys"
    : > "$missing_toks"
    TAB="$(printf '\t')"
    while IFS="$TAB" read -r tok full_line; do
        [ -n "$tok" ] || continue
        grep -Fqx -- "$tok" "$exist_toks" && continue
        grep -Fqx -- "$tok" "$missing_toks" && continue
        # Warn if the same key blob exists with different/restricting options (M7)
        key_only="${tok#*|}"
        if grep -Fq -- "|${key_only}" "$exist_toks"; then
            log_msg WARN "authorized_keys $tgt_raw has key with altered/restricting options — restoring saved entry"
        fi
        printf '%s\n' "$tok" >> "$missing_toks"
        printf '%s\n' "$full_line" >> "$missing_keys"
    done < "$src_parsed"

    add_count="$(wc -l < "$missing_keys" | tr -d '[:space:]')"

    # Check StrictModes across ALL three paths: ~ (/home/root), ~/.ssh, authorized_keys (H5)
    fix_home_perm=0; fix_home_own=0
    fix_dir_perm=0;  fix_dir_own=0
    fix_file_perm=0; fix_file_own=0
    if [ -d "$real_rhome" ]; then
        hmode="$(get_file_mode "$real_rhome")"
        [ -n "$hmode" ] && is_go_writable "$hmode" && fix_home_perm=1
        if [ "$SANDBOX" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
            huid="$(get_file_uid "$real_rhome")"
            [ -n "$huid" ] && [ "$huid" != "0" ] && fix_home_own=1
        fi
    fi
    if [ -d "$real_ssh_dir" ]; then
        dmode="$(get_file_mode "$real_ssh_dir")"
        [ -n "$dmode" ] && is_go_writable "$dmode" && fix_dir_perm=1
        if [ "$SANDBOX" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
            duid="$(get_file_uid "$real_ssh_dir")"
            [ -n "$duid" ] && [ "$duid" != "0" ] && fix_dir_own=1
        fi
    fi
    if [ -f "$real_tgt" ]; then
        fmode="$(get_file_mode "$real_tgt")"
        if [ -n "$fmode" ] && { is_go_writable "$fmode" || ! is_owner_readable "$fmode"; }; then
            fix_file_perm=1
        fi
        if [ "$SANDBOX" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
            fuid="$(get_file_uid "$real_tgt")"
            [ -n "$fuid" ] && [ "$fuid" != "0" ] && fix_file_own=1
        fi
    fi

    perm_drift=$((fix_home_perm + fix_home_own + fix_dir_perm + fix_dir_own + fix_file_perm + fix_file_own))
    if [ "$add_count" -eq 0 ] && [ "$perm_drift" -eq 0 ]; then
        log_msg INFO "ok authorized_keys $tgt_raw (all saved keys present, StrictModes OK)"
        return 0
    fi

    DRIFT_ANY=1
    if [ "$MODE" = "check" ]; then
        [ "$add_count" -gt 0 ] && log_msg CHANGE "DRIFT authorized_keys $tgt_raw: missing $add_count key(s)"
        [ "$perm_drift" -gt 0 ] && log_msg CHANGE "DRIFT authorized_keys $tgt_raw: StrictModes violation (home=${fix_home_perm}/${fix_home_own} dir=${fix_dir_perm}/${fix_dir_own} file=${fix_file_perm}/${fix_file_own})"
        return 0
    fi
    if [ "$MODE" = "dry-run" ]; then
        log_msg CHANGE "DRY-RUN authorized_keys $tgt_raw: would append $add_count key(s), fix_strictmodes=$perm_drift"
        return 0
    fi

    # Repair ~ (chmod go-w, preserving existing read/exec traversal bits)
    if [ "$fix_home_perm" -eq 1 ]; then
        chmod go-w "$real_rhome" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED StrictModes on $rhome_raw (chmod go-w)"; } || { log_msg ERROR "chmod go-w failed on $rhome_raw"; ERROR_ANY=1; }
    fi
    if [ "$fix_home_own" -eq 1 ]; then
        chown 0:0 "$real_rhome" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED owner on $rhome_raw -> 0:0"; } || { log_msg ERROR "chown 0:0 failed on $rhome_raw"; ERROR_ANY=1; }
    fi

    # Create or repair ~/.ssh
    if [ ! -d "$real_ssh_dir" ]; then
        mkdir -p "$real_ssh_dir" && chmod 0700 "$real_ssh_dir" || {
            log_msg ERROR "failed creating $real_ssh_dir"
            ERROR_ANY=1; return 1
        }
        if [ "$(id -u)" -eq 0 ] && [ "$SANDBOX" -eq 0 ]; then
            chown 0:0 "$real_ssh_dir" 2>/dev/null || true
        fi
    else
        if [ "$fix_dir_perm" -eq 1 ]; then
            chmod 0700 "$real_ssh_dir" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED StrictModes on $ssh_dir_raw -> 0700"; } || { log_msg ERROR "chmod 0700 failed on $ssh_dir_raw"; ERROR_ANY=1; }
        fi
        if [ "$fix_dir_own" -eq 1 ]; then
            chown 0:0 "$real_ssh_dir" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED owner on $ssh_dir_raw -> 0:0"; } || { log_msg ERROR "chown 0:0 failed on $ssh_dir_raw"; ERROR_ANY=1; }
        fi
    fi

    if [ "$add_count" -eq 0 ]; then
        if [ "$fix_file_own" -eq 1 ]; then
            chown 0:0 "$real_tgt" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED owner on $tgt_raw -> 0:0"; } || { log_msg ERROR "chown 0:0 failed on $tgt_raw"; ERROR_ANY=1; return 1; }
        fi
        if [ "$fix_file_perm" -eq 1 ]; then
            chmod u+r,go-w "$real_tgt" 2>/dev/null && { CHANGED_ANY=1; log_msg CHANGE "RESTORED StrictModes on $tgt_raw (chmod u+r,go-w)"; } || { log_msg ERROR "chmod u+r,go-w failed on $tgt_raw"; ERROR_ANY=1; return 1; }
        fi
        return 0
    fi

    tgt_parent="$(dirname -- "$real_tgt")"
    tmp="$(mktemp "${tgt_parent}/.c4tp.XXXXXX")" || {
        log_msg ERROR "mktemp failed in $tgt_parent"
        ERROR_ANY=1; return 1
    }
    ACTIVE_TMP="$tmp"
    chmod 0600 "$tmp" 2>/dev/null || true

    if [ "$has_snap" -eq 1 ] && [ -s "$ak_snap" ]; then
        cat "$ak_snap" > "$tmp" || { rm -f "$tmp"; ACTIVE_TMP=""; ERROR_ANY=1; return 1; }
        if file_needs_newline "$tmp"; then
            printf '\n' >> "$tmp"
        fi
    fi
    cat "$missing_keys" >> "$tmp" || { rm -f "$tmp"; ACTIVE_TMP=""; ERROR_ANY=1; return 1; }

    ver_toks="${WORKDIR}/ver_ak_toks.txt"
    extract_ak_entries "$tmp" | awk -F'\t' '{print $1}' > "$ver_toks"
    while IFS= read -r tok; do
        [ -n "$tok" ] || continue
        if ! grep -Fqx -- "$tok" "$ver_toks"; then
            log_msg ERROR "authorized_keys post-build check failed (keeping original)"
            rm -f "$tmp"; ACTIVE_TMP=""
            ERROR_ANY=1; return 1
        fi
    done < "$missing_toks"

    cur_mode=""
    if [ -f "$real_tgt" ]; then
        cur_mode="$(get_file_mode "$real_tgt")"
        if [ -n "$cur_mode" ] && { is_go_writable "$cur_mode" || ! is_owner_readable "$cur_mode"; }; then
            cur_mode="0600"
        fi
    fi
    [ -n "$cur_mode" ] || cur_mode="0600"

    snap_arg=""
    [ "$has_snap" -eq 1 ] && snap_arg="$ak_snap"
    if ! atomic_install "$tmp" "$real_tgt" "$cur_mode" "0:0" "$snap_arg"; then
        ERROR_ANY=1; return 1
    fi

    CHANGED_ANY=1
    log_msg CHANGE "RESTORED authorized_keys $tgt_raw: appended $add_count key(s) (mode=$cur_mode owner=0:0)"
    return 0
}

# Zero-fork check if dpkg / apt-get / apt is actively executing (M4)
is_pkgmgr_active() {
    [ -d /proc ] || return 1
    for _ipa_cf in /proc/[0-9]*/comm; do
        [ -r "$_ipa_cf" ] || continue
        IFS= read -r _ipa_cn < "$_ipa_cf" 2>/dev/null || continue
        case "$_ipa_cn" in
            dpkg|apt-get|apt) return 0 ;;
        esac
    done
    return 1
}

# Detect full OS dist-upgrade / full-upgrade (upmand will reboot right after; avoid killing director mid-handoff)
is_dist_upgrade_active() {
    [ -d /proc ] || return 1
    for _idu_cf in /proc/[0-9]*/comm; do
        [ -r "$_idu_cf" ] || continue
        IFS= read -r _idu_cn < "$_idu_cf" 2>/dev/null || continue
        case "$_idu_cn" in
            apt-get|apt)
                _idu_dir="${_idu_cf%/comm}"
                [ -r "${_idu_dir}/cmdline" ] || continue
                _idu_cmd=" $(tr '\0' ' ' < "${_idu_dir}/cmdline" 2>/dev/null) "
                case "$_idu_cmd" in
                    *" dist-upgrade "*|*" full-upgrade "*) return 0 ;;
                esac
                ;;
        esac
    done
    return 1
}

# Safely signal a daemon via pidfile: reject symlinks, line 1 only, PID > 1,
# AND verify both argv[0] basename and full cmdline pattern (C2, C3, M10).
# All variables prefixed `_sp_` (POSIX sh has no `local`) so caller loops are never clobbered.
signal_pidfile() {
    _sp_pfile="$1"
    _sp_sig="$2"
    _sp_svc="$3"
    _sp_expect_a0="$4"
    _sp_expect_cmd="$5"
    _sp_warn_miss="${6:-1}"

    if [ -L "$_sp_pfile" ]; then
        log_msg WARN "RELOAD $_sp_svc: refusing symlink pidfile $_sp_pfile"
        return 1
    fi
    if [ ! -f "$_sp_pfile" ]; then
        if [ "$_sp_warn_miss" -eq 1 ]; then
            log_msg WARN "RELOAD $_sp_svc: pidfile absent ($_sp_pfile) — manual restart may be needed"
        else
            log_msg INFO "RELOAD $_sp_svc: pidfile absent ($_sp_pfile)"
        fi
        return 0
    fi
    _sp_pid="$(head -n 1 "$_sp_pfile" 2>/dev/null | tr -d '[:space:]')"
    case "$_sp_pid" in
        ''|*[!0-9]*)
            log_msg WARN "RELOAD $_sp_svc: invalid pid in $_sp_pfile"
            return 1
            ;;
    esac
    if [ "$_sp_pid" -le 1 ] 2>/dev/null; then
        log_msg WARN "RELOAD $_sp_svc: refusing unsafe pid $_sp_pid in $_sp_pfile"
        return 1
    fi
    if ! kill -0 "$_sp_pid" 2>/dev/null; then
        log_msg WARN "RELOAD $_sp_svc: pid $_sp_pid not running (stale pidfile $_sp_pfile)"
        return 0
    fi
    if [ ! -r "/proc/${_sp_pid}/cmdline" ]; then
        log_msg WARN "RELOAD $_sp_svc: cannot inspect /proc/${_sp_pid}/cmdline — refusing to signal"
        return 1
    fi

    _sp_arg0="$(tr '\0' '\n' < "/proc/${_sp_pid}/cmdline" 2>/dev/null | head -n 1)"
    _sp_word="${_sp_arg0%% *}"
    _sp_word="${_sp_word%:}"
    _sp_base="${_sp_word##*/}"
    _sp_cmdline="$(tr '\0' ' ' < "/proc/${_sp_pid}/cmdline" 2>/dev/null)"

    _sp_a0_ok=0
    _sp_rem="$_sp_expect_a0"
    while [ -n "$_sp_rem" ]; do
        case "$_sp_rem" in *\|*) _sp_pat="${_sp_rem%%|*}"; _sp_rem="${_sp_rem#*|}" ;; *) _sp_pat="$_sp_rem"; _sp_rem="" ;; esac
        if [ "$_sp_base" = "$_sp_pat" ]; then _sp_a0_ok=1; break; fi
    done
    if [ "$_sp_a0_ok" -ne 1 ]; then
        log_msg WARN "RELOAD $_sp_svc: pid $_sp_pid argv0='$_sp_base' not in '$_sp_expect_a0' — refusing to signal"
        return 1
    fi

    _sp_cmd_ok=0
    _sp_rem="$_sp_expect_cmd"
    while [ -n "$_sp_rem" ]; do
        case "$_sp_rem" in *\|*) _sp_pat="${_sp_rem%%|*}"; _sp_rem="${_sp_rem#*|}" ;; *) _sp_pat="$_sp_rem"; _sp_rem="" ;; esac
        case "$_sp_cmdline" in *"$_sp_pat"*) _sp_cmd_ok=1; break ;; esac
    done
    if [ "$_sp_cmd_ok" -ne 1 ]; then
        log_msg WARN "RELOAD $_sp_svc: pid $_sp_pid cmdline does not match '$_sp_expect_cmd' — refusing to signal"
        return 1
    fi

    if kill "-${_sp_sig}" "$_sp_pid" 2>/dev/null; then
        log_msg CHANGE "RELOAD $_sp_svc: sent SIG${_sp_sig} to pid $_sp_pid ($_sp_base)"
    else
        log_msg WARN "RELOAD $_sp_svc: failed sending SIG${_sp_sig} to pid $_sp_pid"
    fi
    return 0
}

reload_queued_services() {
    # Store deferred reloads on tmpfs /run so they never survive a reboot (M4)
    if [ -d /run ] && [ -w /run ]; then
        _rqs_pending="/run/c4-trust-persist.pending-reload"
    else
        _rqs_pending="${STATE_DIR}/.pending-reload"
    fi

    _rqs_sysman=0
    if [ "$SANDBOX" -eq 0 ]; then
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            systemctl is-active --quiet sysman.service 2>/dev/null 9>&- && _rqs_sysman=1
        elif pidof sysmand >/dev/null 2>&1; then
            _rqs_sysman=1
        fi
        if [ "$DO_RELOAD" -eq 0 ] && [ "$_rqs_sysman" -eq 0 ]; then
            rm -f "$_rqs_pending" "${STATE_DIR}/.pending-reload" 2>/dev/null || true
        fi
    fi

    if [ "$SANDBOX" -eq 0 ] && [ "$MODE" = "apply" ] && [ "$DO_RELOAD" -eq 1 ] && [ -s "$_rqs_pending" ] && [ ! -L "$_rqs_pending" ]; then
        _rqs_prev="$(head -n 1 "$_rqs_pending" 2>/dev/null | tr -d '[:space:]')"
        queue_services "$_rqs_prev"
    fi

    [ -n "$SERVICES_TO_RELOAD" ] || return 0

    if [ -n "$RELOAD_LOG" ]; then
        printf '%s\n' "$SERVICES_TO_RELOAD" > "$RELOAD_LOG"
    fi

    if [ "$DO_RELOAD" -ne 1 ] || [ "$SANDBOX" -eq 1 ] || [ "$MODE" != "apply" ]; then
        return 0
    fi

    if [ "$FROM_APT" -eq 0 ] && is_pkgmgr_active; then
        if [ ! -L "$_rqs_pending" ]; then
            printf '%s\n' "$SERVICES_TO_RELOAD" > "${_rqs_pending}.tmp.$$" 2>/dev/null && \
                mv -f "${_rqs_pending}.tmp.$$" "$_rqs_pending" 2>/dev/null || rm -f "${_rqs_pending}.tmp.$$"
        fi
        log_msg CHANGE "DEFER reload (${SERVICES_TO_RELOAD}): package manager active; will flush after transaction"
        return 0
    fi
    if [ "$FROM_APT" -eq 1 ] && is_dist_upgrade_active; then
        if [ ! -L "$_rqs_pending" ]; then
            printf '%s\n' "$SERVICES_TO_RELOAD" > "${_rqs_pending}.tmp.$$" 2>/dev/null && \
                mv -f "${_rqs_pending}.tmp.$$" "$_rqs_pending" 2>/dev/null || rm -f "${_rqs_pending}.tmp.$$"
        fi
        log_msg CHANGE "DEFER reload (${SERVICES_TO_RELOAD}): dist-upgrade in progress (files restored; awaiting reboot or timer)"
        return 0
    fi

    rm -f "$_rqs_pending" 2>/dev/null || true

    _rqs_rem="$SERVICES_TO_RELOAD"
    while [ -n "$_rqs_rem" ]; do
        case "$_rqs_rem" in *,*) _rqs_svc="${_rqs_rem%%,*}"; _rqs_rem="${_rqs_rem#*,}" ;; *) _rqs_svc="$_rqs_rem"; _rqs_rem="" ;; esac
        case "$_rqs_svc" in
            sshd)
                # Socket-activated sshd reads sshd_config on each new connection; never restart sshd.service.
                signal_pidfile /var/run/sshd.pid HUP sshd "sshd" "sshd" 0 || true
                ;;
            nginx)
                [ "$_rqs_sysman" -eq 1 ] && { signal_pidfile /var/run/nginx/nginx.pid HUP nginx "nginx" "nginx" 1 || true; }
                ;;
            mosquitto)
                # Use SIGTERM (not SIGHUP) so both Mosquitto 1.x (OS 3.x) and 2.x cleanly reload cafile via sysmand (H10)
                [ "$_rqs_sysman" -eq 1 ] && { signal_pidfile /var/run/mosquitto/mosquitto.pid TERM mosquitto "mosquitto" "mosquitto.conf" 1 || true; }
                ;;
            mosquitto-jwt-auth)
                # libmosquitto_jwt_auth reads api.pem on init; SIGTERM lets sysmand respawn cleanly
                [ "$_rqs_sysman" -eq 1 ] && { signal_pidfile /var/run/mosquitto/mosquitto-jwt-auth.pid TERM mosquitto-jwt-auth "mosquitto-jwt-auth|mosquitto" "mosquitto-jwt-auth.conf" 1 || true; }
                ;;
            broker)
                # /control4/bin/broker traps TERM and kills its node child before sysmand respawns it;
                # also accept direct node exec for future/OS 3.x compatibility (C2).
                [ "$_rqs_sysman" -eq 1 ] && { signal_pidfile /var/run/broker.pid TERM broker "sh|bash|dash|broker|node" "/control4/bin/broker|/broker/broker.js" 1 || true; }
                ;;
            director)
                [ "$_rqs_sysman" -eq 1 ] && { signal_pidfile /var/run/director.pid TERM director "director" "/control4/bin/director" 1 || true; }
                ;;
            *)
                log_msg WARN "unknown reload target ignored: $_rqs_svc"
                ;;
        esac
    done
}

main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --check)       MODE="check" ;;
            --dry-run)     MODE="dry-run" ;;
            --reload)      DO_RELOAD=1 ;;
            --no-reload)   DO_RELOAD=0 ;;
            --from-apt)    FROM_APT=1 ;;
            --delay)
                shift; [ $# -gt 0 ] || { echo "missing value for --delay" >&2; exit 1; }
                DELAY_SEC="$1"
                ;;
            --state-dir)
                shift; [ $# -gt 0 ] || { echo "missing value for --state-dir" >&2; exit 1; }
                STATE_DIR="$(printf '%s' "$1" | sed 's:/*$::')"
                [ -n "$STATE_DIR" ] || { echo "ERROR: invalid --state-dir" >&2; exit 1; }
                ;;
            --root)
                shift; [ $# -gt 0 ] || { echo "missing value for --root" >&2; exit 1; }
                stripped="$(printf '%s' "$1" | sed 's:/*$::')"
                if [ -z "$stripped" ]; then
                    echo "ERROR: --root / is not allowed; omit --root for live mode" >&2
                    exit 1
                fi
                SANDBOX=1
                ROOT_DIR="$stripped"
                ;;
            --sshd-bin)
                shift; [ $# -gt 0 ] || { echo "missing value for --sshd-bin" >&2; exit 1; }
                SSHD_BIN="$1"
                ;;
            --reload-log)
                shift; [ $# -gt 0 ] || { echo "missing value for --reload-log" >&2; exit 1; }
                RELOAD_LOG="$1"
                ;;
            --skip-ssh)    SKIP_SSH=1 ;;
            --quiet)       QUIET=1 ;;
            --version)     echo "c4-trust-persist $VERSION"; exit 0 ;;
            -h|--help)     usage; exit 0 ;;
            *)
                echo "unknown option: $1" >&2
                usage >&2
                exit 1
                ;;
        esac
        shift
    done

    for tool in awk openssl cmp mktemp stat tail sed grep tr wc head; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            log_msg ERROR "required tool not found: $tool"
            exit 1
        fi
    done

    if [ "$SANDBOX" -eq 1 ]; then
        [ -d "$ROOT_DIR" ] || { echo "ERROR: --root directory does not exist: $ROOT_DIR" >&2; exit 1; }
        REAL_ROOT="$(canon_path "$ROOT_DIR")" || { echo "ERROR: cannot canonicalize --root: $ROOT_DIR" >&2; exit 1; }
        [ "$REAL_ROOT" != "/" ] || { echo "ERROR: --root resolves to /" >&2; exit 1; }
    fi

    case "$DELAY_SEC" in
        0|'') ;;
        *[!0-9]*)
            log_msg ERROR "invalid --delay value: $DELAY_SEC"
            exit 1
            ;;
        *)
            sleep "$DELAY_SEC"
            ;;
    esac

    acquire_lock || exit 1

    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/c4tp-work.XXXXXX")" || {
        log_msg ERROR "failed creating temp workdir"
        exit 1
    }
    chmod 0700 "$WORKDIR" 2>/dev/null || true
    printf '\n' > "${WORKDIR}/nl.bin"

    # 1. Always enforce SSH access FIRST so a cert error can never block SSH recovery
    if [ "$SKIP_SSH" -eq 0 ]; then
        check_root_shell
        ensure_sshd_config || true
        ensure_authorized_keys || true
    fi

    # 2. Enforce each certificate bundle declared in targets.conf (inline # stripped, 6th _extra, leading / required) (L1, M5)
    tconf="${STATE_DIR}/targets.conf"
    rules_seen=0
    targets_found=0
    if [ -r "$tconf" ]; then
        while IFS= read -r raw_line || [ -n "$raw_line" ]; do
            line="$(printf '%s' "$raw_line" | sed 's/\r$//; s/#.*//')"
            [ -n "$(printf '%s' "$line" | tr -d '[:space:]')" ] || continue
            IFS='|' read -r src_rel tgt_raw def_mode def_owner reload_svcs _extra <<EOF
$line
EOF
            src_rel="$(printf '%s' "${src_rel:-}" | tr -d '[:space:]')"
            tgt_raw="$(printf '%s' "${tgt_raw:-}" | tr -d '[:space:]')"
            def_mode="$(printf '%s' "${def_mode:-}" | tr -d '[:space:]')"
            def_owner="$(printf '%s' "${def_owner:-}" | tr -d '[:space:]')"
            reload_svcs="$(printf '%s' "${reload_svcs:-}" | tr -d '[:space:]')"
            [ -n "$src_rel" ] && [ -n "$tgt_raw" ] || continue
            case "$tgt_raw" in
                /*) ;;
                *)
                    log_msg WARN "skipping invalid relative target path in targets.conf: $tgt_raw"
                    ERROR_ANY=1
                    continue
                    ;;
            esac
            rules_seen=$((rules_seen + 1))
            ensure_cert_target "$src_rel" "$tgt_raw" "$def_mode" "$def_owner" "$reload_svcs" || true
            [ "$TARGET_EXISTED" -eq 1 ] && targets_found=$((targets_found + 1))
        done < "$tconf"
        if [ "$rules_seen" -gt 0 ] && [ "$targets_found" -eq 0 ]; then
            log_msg WARN "targets.conf has $rules_seen rule(s) but 0 target bundles exist on disk (did OS relocate certs?)"
        fi
    else
        log_msg ERROR "targets.conf not found at $tconf"
        ERROR_ANY=1
    fi

    # 3. Reload affected services (deduplicated, deferred if dpkg/apt is active)
    reload_queued_services

    if [ "$ERROR_ANY" -ne 0 ]; then
        exit 1
    fi
    if [ "$MODE" = "check" ] && [ "$DRIFT_ANY" -ne 0 ]; then
        exit 2
    fi
    exit 0
}

main "$@"
