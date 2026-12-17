#!/bin/sh
# test_c4_trust_persist.sh — Isolated sandbox test suite for c4-trust-persist.sh & install.sh (v1.2.3).
#
# Runs entirely inside a temporary --root directory; touches ZERO live system files.
# Set TEST_SH=dash (or bash/sh) to test under a specific POSIX shell.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
SCRIPT="${SCRIPT_DIR}/c4-trust-persist.sh"
INSTALLER="${SCRIPT_DIR}/install.sh"
TEST_SH="${TEST_SH:-sh}"
SSHD_BIN="${SSHD_BIN:-/usr/sbin/sshd}"

PASS=0
FAIL=0
BASE="$(mktemp -d "${TMPDIR:-/tmp}/c4tp-suite.XXXXXX")"
trap 'rm -rf "$BASE"' EXIT INT TERM

pass() { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1"; }
assert_eq() { if [ "$1" = "$2" ]; then pass "$3"; else fail "$3 (got='$1' expected='$2')"; fi; }

run_tp() { "$TEST_SH" "$SCRIPT" "$@"; }

cert_count() {
    c="$(grep -cE -- '-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----' "$1" 2>/dev/null)" || c=0
    printf '%s' "$c"
}
get_mode() { stat -L -c '%a' "$1" 2>/dev/null || stat -L -f '%Lp' "$1" 2>/dev/null; }
hash_files() { sha256sum "$@" 2>/dev/null || shasum -a 256 "$@"; }

gen_cert() {
    cn="$1"; out="$2"; days="${3:-365}"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "${BASE}/tmp.key" -out "$out" -days "$days" -nodes \
        -subj "/O=Test/CN=${cn}" >/dev/null 2>&1
    rm -f "${BASE}/tmp.key"
}
cert_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//'; }

has_fp() {
    bundle="$1"; want="$2"
    rm -rf "${BASE}/fpchk" && mkdir -p "${BASE}/fpchk"
    awk -v dir="${BASE}/fpchk" '
        { sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
        /^-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----$/ { in_c=1; n++; f=sprintf("%s/%d.pem",dir,n) }
        in_c { if ($0 != "") print > f }
        /^-----END (TRUSTED |X509 )?CERTIFICATE-----$/ { close(f); in_c=0 }
    ' "$bundle"
    for f in "${BASE}/fpchk"/*.pem; do
        [ -e "$f" ] || continue
        [ "$(cert_fp "$f")" = "$want" ] && return 0
    done
    return 1
}

HOSTKEY_LINE="HostKey /etc/ssh/ssh_host_ed25519_key"
for hk in /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key; do
    if [ -r "$hk" ]; then HOSTKEY_LINE="HostKey $hk"; break; fi
done

USE_REAL_SSHD=0
if [ -x "$SSHD_BIN" ] && [ "$(id -u)" -eq 0 ] && "$SSHD_BIN" -t >/dev/null 2>&1; then
    USE_REAL_SSHD=1
else
    cat > "${BASE}/mock_sshd" <<'EOF'
#!/bin/sh
mode=""; cfg=""; cspec=""
while [ $# -gt 0 ]; do
    case "$1" in
        -t) mode="t" ;;
        -T) mode="T" ;;
        -f) shift; cfg="$1" ;;
        -C) shift; cspec="$1" ;;
        -o) shift ;;
    esac
    shift
done
grep -q 'INVALID_DIRECTIVE_BOOM' "$cfg" && { echo "bad config" >&2; exit 1; }
if [ "$mode" = "T" ] && grep -qiE '^[[:space:]]*Match.*LocalPort' "$cfg"; then
    case "$cspec" in *lport=*) ;; *) echo "'Match LocalPort' without lport" >&2; exit 255 ;; esac
fi
[ "$mode" = "t" ] && exit 0
flat="${cfg}.mockflat"; : > "$flat"
while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in
        Include\ *)
            for f in ${l#Include }; do [ -r "$f" ] && cat "$f" >> "$flat" && printf '\n' >> "$flat"; done ;;
        *) printf '%s\n' "$l" >> "$flat" ;;
    esac
done < "$cfg"
awk '
    function getv(s, v) { v=s; sub(/^[ \t]*[^ \t=]+([ \t]+|[ \t]*=[ \t]*)/,"",v); sub(/[ \t]*#.*$/,"",v); gsub(/^"|"$/,"",v); return v }
    BEGIN { active=1; in_m=0 }
    { sub(/\r$/, "") }
    /^[ \t]*[Mm][Aa][Tt][Cc][Hh]([ \t]+|[ \t]*=)/ {
        lo = tolower($0)
        if (lo ~ /user([ \t]+|[ \t]*=)root/ || lo ~ /address[ \t]+!127\.0\.0\.1/ || lo ~ /localport[ \t]+22/) { active=1; in_m=1 }
        else { active=0; in_m=0 }
        next
    }
    !active { next }
    /^[ \t]*[Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]([ \t]+|[ \t]*=)/ { if(!p || in_m) p=tolower(getv($0)) }
    /^[ \t]*[Pp][Uu][Bb][Kk][Ee][Yy][Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn]([ \t]+|[ \t]*=)/ { if(!u || in_m) u=tolower(getv($0)) }
    /^[ \t]*[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Ee][Dd][Kk][Ee][Yy][Ss][Ff][Ii][Ll][Ee]([ \t]+|[ \t]*=)/ { if(!a || in_m) a=getv($0) }
    /^[ \t]*[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Cc][Aa][Tt][Ii][Oo][Nn][Mm][Ee][Tt][Hh][Oo][Dd][Ss]([ \t]+|[ \t]*=)/ { am=tolower(getv($0)) }
    /^[ \t]*[Ff][Oo][Rr][Cc][Ee][Cc][Oo][Mm][Mm][Aa][Nn][Dd]([ \t]+|[ \t]*=)/ { fc=tolower(getv($0)) }
    /^[ \t]*[Cc][Hh][Rr][Oo][Oo][Tt][Dd][Ii][Rr][Ee][Cc][Tt][Oo][Rr][Yy]([ \t]+|[ \t]*=)/ { ch=tolower(getv($0)) }
    /^[ \t]*[Dd][Ee][Nn][Yy][Uu][Ss][Ee][Rr][Ss]([ \t]+|[ \t]*=)/ { print "denyusers " tolower(getv($0)) }
    /^[ \t]*[Aa][Ll][Ll][Oo][Ww][Uu][Ss][Ee][Rr][Ss]([ \t]+|[ \t]*=)/ { print "allowusers " tolower(getv($0)) }
    /^[ \t]*[Dd][Ee][Nn][Yy][Gg][Rr][Oo][Uu][Pp][Ss]([ \t]+|[ \t]*=)/ { print "denygroups " tolower(getv($0)) }
    /^[ \t]*[Aa][Ll][Ll][Oo][Ww][Gg][Rr][Oo][Uu][Pp][Ss]([ \t]+|[ \t]*=)/ { print "allowgroups " tolower(getv($0)) }
    END {
        print "permitrootlogin " (p ? p : "prohibit-password")
        print "pubkeyauthentication " (u ? u : "yes")
        print "authorizedkeysfile " (a ? a : ".ssh/authorized_keys")
        print "authenticationmethods " (am ? am : "any")
        print "forcecommand " (fc ? fc : "none")
        print "chrootdirectory " (ch ? ch : "none")
    }
' "$flat"
rm -f "$flat"
EOF
    chmod +x "${BASE}/mock_sshd"
    SSHD_BIN="${BASE}/mock_sshd"
fi

make_env() {
    name="$1"
    R="${BASE}/${name}/root"; S="${BASE}/${name}/state"
    mkdir -p "$R/opt/control4/etc/ssl/certs" "$R/etc/mosquitto/certs" "$R/etc/openvpn" \
             "$R/etc/ssh" "$R/home/root/.ssh" "$S/certs"
    chmod 0700 "$R/home/root" "$R/home/root/.ssh"
    echo "root:x:0:0:root:/home/root:/bin/sh" > "$R/etc/passwd"

    cp "${BASE}/custom_ca.pem" "$S/certs/ca.pem"
    cp "${BASE}/custom_api.pem" "$S/certs/api.pem"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOne123456789012345678901234567890 owner@test\n' > "$S/authorized_keys"
    printf 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQTestKeyTwo1234567890123456789012345678901234567890 root@corex\n' >> "$S/authorized_keys"

    cat > "$S/targets.conf" <<'EOF'
  # indented comment
certs/ca.pem|/opt/control4/etc/ssl/certs/clientca-prod.pem|0644|root:root|nginx,mosquitto-jwt-auth,broker,director # inline comment
certs/api.pem|/opt/control4/etc/ssl/certs/api.pem|0644|root:root|mosquitto-jwt-auth,broker
certs/ca.pem|/etc/mosquitto/certs/ca-chain.pem|0640|mosquitto:certusers|mosquitto,mosquitto-jwt-auth
certs/ca.pem|/etc/openvpn/clientca-prod.pem|0644|root:root|nginx,mosquitto-jwt-auth,broker,director
EOF

    cat "${BASE}/c4_root.pem" "${BASE}/custom_ca.pem" > "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
    cat "${BASE}/c4_api_old.pem" "${BASE}/custom_api.pem" > "$R/opt/control4/etc/ssl/certs/api.pem"
    cat "${BASE}/mqtt_root.pem" "${BASE}/custom_ca.pem" > "$R/etc/mosquitto/certs/ca-chain.pem"
    chmod 0644 "$R/opt/control4/etc/ssl/certs/clientca-prod.pem" "$R/opt/control4/etc/ssl/certs/api.pem"
    chmod 0640 "$R/etc/mosquitto/certs/ca-chain.pem"
    ln -s /nonexistent/dangling.pem "$R/etc/openvpn/clientca-prod.pem"

    if [ "$USE_REAL_SSHD" -eq 1 ] && [ -r /etc/ssh/sshd_config ]; then
        cp /etc/ssh/sshd_config "$R/etc/ssh/sshd_config"
    else
        cat > "$R/etc/ssh/sshd_config" <<EOF
${HOSTKEY_LINE}
PermitRootLogin yes
AuthorizedKeysFile	.ssh/authorized_keys
PasswordAuthentication no
Match User snappy
    X11Forwarding no
    ForceCommand /bin/false
EOF
    fi
    chmod 0640 "$R/etc/ssh/sshd_config"
    cp "$S/authorized_keys" "$R/home/root/.ssh/authorized_keys"
    chmod 0640 "$R/home/root/.ssh/authorized_keys"
}

echo "=== c4-trust-persist test suite (sh=$TEST_SH real_sshd=$USE_REAL_SSHD) ==="
gen_cert "C4 Official Root CA" "${BASE}/c4_root.pem" 365
gen_cert "C4 Official Root CA 2027" "${BASE}/c4_root_new.pem" 365
gen_cert "C4 API Old" "${BASE}/c4_api_old.pem" 365
gen_cert "ADI Platform API 2026" "${BASE}/c4_api_2026.pem" 365
gen_cert "SnapOne MQTT CA" "${BASE}/mqtt_root.pem" 365
gen_cert "Custom Jailbreak CA" "${BASE}/custom_ca.pem" 365
gen_cert "Custom Intermediate CA" "${BASE}/custom_ca2.pem" 365
gen_cert "Custom API JWT" "${BASE}/custom_api.pem" 365
# Expiring within 15 days (for proactive 30-day warning)
gen_cert "Soon Expiring CA" "${BASE}/soon_ca.pem" 15
# Expires in 86400s (< 86401 -> fails checkend 86401 immediately, works on OpenSSL 3 & LibreSSL!)
gen_cert "Expired CA" "${BASE}/exp_ca.pem" 1
# Also a second <24h cert to simulate far-future clock where ALL official certs appear expired
gen_cert "Expired Official" "${BASE}/exp_off.pem" 1

FP_CA="$(cert_fp "${BASE}/custom_ca.pem")"
FP_CA2="$(cert_fp "${BASE}/custom_ca2.pem")"
FP_API="$(cert_fp "${BASE}/custom_api.pem")"
FP_API_2026="$(cert_fp "${BASE}/c4_api_2026.pem")"
FP_C4_NEW="$(cert_fp "${BASE}/c4_root_new.pem")"

# T1: Idempotency + dangling symlink + inline comment + missing trailing newline on sshd_config
make_env t1
H1="$(hash_files "$R/opt/control4/etc/ssl/certs/api.pem" "$R/etc/ssh/sshd_config" "$R/etc/mosquitto/certs/ca-chain.pem")"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "0" "T1a: --check returns 0 on patched system"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t1.rel" --quiet
assert_eq "$?" "0" "T1b: apply returns 0"
assert_eq "$H1" "$(hash_files "$R/opt/control4/etc/ssl/certs/api.pem" "$R/etc/ssh/sshd_config" "$R/etc/mosquitto/certs/ca-chain.pem")" "T1c: files untouched byte-for-byte"
assert_eq "$([ -f "${BASE}/t1.rel" ] && echo yes || echo no)" "no" "T1d: zero reloads on no-op"
# Missing trailing newline in sshd_config must NOT cause false drift (L5)
printf '%s\nPermitRootLogin yes\nAuthorizedKeysFile .ssh/authorized_keys' "$HOSTKEY_LINE" > "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "0" "T1e: sshd_config without trailing newline produces 0 false drift"

# T2: C4_Replace_Cert_Patch simulation (no trailing NL, new ADI cert, director untouched)
make_env t2
awk '{ printf "%s%s", (NR>1 ? "\n" : ""), $0 }' "${BASE}/c4_api_2026.pem" > "$R/opt/control4/etc/ssl/certs/api.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "2" "T2a: --check detects api.pem drift (exit 2)"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --dry-run --quiet
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api.pem")" "1" "T2b: --dry-run leaves api.pem untouched"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t2.rel" --quiet
assert_eq "$?" "0" "T2c: apply restores api.pem"
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api.pem")" "2" "T2d: api.pem has 2 certs"
has_fp "$R/opt/control4/etc/ssl/certs/api.pem" "$FP_API_2026" && has_fp "$R/opt/control4/etc/ssl/certs/api.pem" "$FP_API" && pass "T2e: both official ADI 2026 + custom API present" || fail "T2e"
assert_eq "$(cat "${BASE}/t2.rel")" "mosquitto-jwt-auth,broker" "T2f: only mosquitto-jwt-auth,broker reloaded"
rm -f "${BASE}/t2.rel"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t2.rel" --quiet
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api.pem")" "2" "T2g: repeat run no dup"
assert_eq "$([ -f "${BASE}/t2.rel" ] && echo yes || echo no)" "no" "T2h: repeat run zero reloads"

# T3: Full OS upgrade + "=" syntax + Match LocalPort (H1) + inline comment in targets.conf (L1) + dedup reload
make_env t3
cp "${BASE}/c4_root_new.pem" "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
cp "${BASE}/c4_api_2026.pem" "$R/opt/control4/etc/ssl/certs/api.pem"
cp "${BASE}/mqtt_root.pem" "$R/etc/mosquitto/certs/ca-chain.pem"
chmod 0640 "$R/etc/mosquitto/certs/ca-chain.pem"
cat > "$R/etc/ssh/sshd_config" <<EOF
${HOSTKEY_LINE}
PermitRootLogin=no
PubkeyAuthentication = no
AuthorizedKeysFile=none
PasswordAuthentication no
Match LocalPort 22
    X11Forwarding no
Match User snappy
    PermitRootLogin no
EOF
chmod 0640 "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t3.rel" --quiet
assert_eq "$?" "0" "T3a: full upgrade + '=' syntax + Match LocalPort restored (H1)"
has_fp "$R/opt/control4/etc/ssl/certs/clientca-prod.pem" "$FP_C4_NEW" && has_fp "$R/opt/control4/etc/ssl/certs/clientca-prod.pem" "$FP_CA" && pass "T3b: clientca-prod restored" || fail "T3b"
assert_eq "$(get_mode "$R/etc/mosquitto/certs/ca-chain.pem")" "640" "T3c: ca-chain mode 640 preserved"
printf '%s\n' "$(cat "${BASE}/t3.rel")" | grep -q 'director' && pass "T3d: inline # comment stripped from reload_svcs (L1)" || fail "T3d"
assert_eq "$(tr ',' '\n' < "${BASE}/t3.rel" | grep -c '^mosquitto-jwt-auth$')" "1" "T3e: reloads deduplicated"
awk '/^Match /{exit}{print}' "$R/etc/ssh/sshd_config" | grep -q '^PasswordAuthentication no$' && pass "T3f: PasswordAuthentication no preserved" || fail "T3f"

# T4: Quoted multi-path AuthorizedKeysFile (H6) + Include drop-in + prohibit-password
make_env t4
cat > "$R/etc/ssh/sshd_config" <<EOF
${HOSTKEY_LINE}
PermitRootLogin prohibit-password
AuthorizedKeysFile "/etc/ssh/a" "/etc/ssh/my keys"
EOF
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$?" "0" "T4a: quoted multi-path AuthorizedKeysFile updated cleanly (H6)"
grep -Fq 'AuthorizedKeysFile	.ssh/authorized_keys "/etc/ssh/a" "/etc/ssh/my keys"' "$R/etc/ssh/sshd_config" && pass "T4b: original quoted paths preserved verbatim (H6)" || fail "T4b: $(grep AuthorizedKeysFile "$R/etc/ssh/sshd_config")"
grep -q '^PermitRootLogin prohibit-password$' "$R/etc/ssh/sshd_config" && pass "T4c: prohibit-password preserved" || fail "T4c"
# Quoted .ssh/authorized_keys already present -> no-op!
printf '%s\nPermitRootLogin yes\nAuthorizedKeysFile ".ssh/authorized_keys" "/etc/ssh/b"\n' "$HOSTKEY_LINE" > "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "0" "T4d: quoted .ssh/authorized_keys recognized as already present"
# Include drop-in denying root
mkdir -p "$R/etc/ssh/sshd_config.d"
printf 'PermitRootLogin no\nPubkeyAuthentication no\n' > "$R/etc/ssh/sshd_config.d/99-lock.conf"
printf '%s\nInclude %s/etc/ssh/sshd_config.d/99-lock.conf\n#PermitRootLogin no\n' "$HOSTKEY_LINE" "$R" > "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$?" "0" "T4e: directives pinned BEFORE Include win"

# T5: All 5 sshd -T lockout vectors caught (H7) + 0-byte sshd_config
make_env t5
for vec in "AllowUsers root@127.0.0.1" "DenyUsers *" "DenyGroups root" "AuthenticationMethods password" "ForceCommand /bin/false"; do
    printf '%s\nPermitRootLogin yes\nAuthorizedKeysFile .ssh/authorized_keys\n%s\n' "$HOSTKEY_LINE" "$vec" > "$R/etc/ssh/sshd_config"
    run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet >/dev/null
    assert_eq "$?" "1" "T5: caught lockout directive '$vec' (H7)"
done
# Negative check: DenyUsers !root * allows root!
printf '%s\nPermitRootLogin yes\nAuthorizedKeysFile .ssh/authorized_keys\nDenyUsers !root *\n' "$HOSTKEY_LINE" > "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "0" "T5f: DenyUsers !root * accepted"
: > "$R/etc/ssh/sshd_config"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet >/dev/null
assert_eq "$?" "1" "T5g: 0-byte sshd_config errors"

# T6: authorized_keys: ~ StrictModes (H5), dir-as-file (H4), option neutralization (M7), option-prefixed keys, 0000 mode
make_env t6
chmod 0777 "$R/home/root"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "2" "T6a: --check catches /home/root 0777 StrictModes (H5)"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$(get_mode "$R/home/root")" "755" "T6b: /home/root 0777 repaired via chmod go-w -> 755 (H5)"
# Key neutralization with command="/bin/false" must be caught and unrestricted key restored (M7)
printf 'command="/bin/false",expiry-time="19700101" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOne123456789012345678901234567890 owner@test\n' > "$R/home/root/.ssh/authorized_keys"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "2" "T6c: command=/bin/false key neutralization detected as drift (M7)"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet >/dev/null
grep -q '^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOne' "$R/home/root/.ssh/authorized_keys" && pass "T6d: unrestricted saved key restored (M7)" || fail "T6d"
# authorized_keys is a directory -> refuse! (H4)
rm -f "$R/home/root/.ssh/authorized_keys" && mkdir -p "$R/home/root/.ssh/authorized_keys"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet >/dev/null
assert_eq "$?" "1" "T6e: authorized_keys as directory refused (H4)"
assert_eq "$(ls -A "$R/home/root/.ssh/authorized_keys" | wc -l | tr -d '[:space:]')" "0" "T6f: nothing moved inside directory (H4)"
# Option-prefixed saved keys
rmdir "$R/home/root/.ssh/authorized_keys"
cat > "$S/authorized_keys" <<'EOF'
from="192.168.1.0/24",command="/bin/echo ssh-rsa decoy" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOptionKeyOne123456789012345678901234567 opt@test
from="192.168.1.0/24",command="/bin/echo ssh-rsa decoy" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOptionKeyOne123456789012345678901234567 dup@test
EOF
chmod 0777 "$R/home/root/.ssh"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$(wc -l < "$R/home/root/.ssh/authorized_keys" | tr -d '[:space:]')" "1" "T6g: option-prefixed key saved & deduped"
assert_eq "$(get_mode "$R/home/root/.ssh")" "700" "T6h: .ssh 0777 -> 700"

# T7: Symlink preservation + ~/.ssh missing-file sandbox escape (H3) + --root / + --state-dir ///
make_env t7
OUT_DIR="${BASE}/outside_ssh"; mkdir -p "$OUT_DIR"; chmod 0777 "$OUT_DIR"
rm -rf "$R/home/root/.ssh" && ln -s "$OUT_DIR" "$R/home/root/.ssh"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet >/dev/null
assert_eq "$?" "1" "T7a: ~/.ssh symlink escaping --root rejected (H3)"
assert_eq "$([ -e "$OUT_DIR/authorized_keys" ] && echo yes || echo no)" "no" "T7b: no file created outside sandbox (H3)"
assert_eq "$(get_mode "$OUT_DIR")" "777" "T7c: outside dir NOT chmodded (H3)"
chmod 0700 "$OUT_DIR"
# Valid in-sandbox symlink preserves symlink & mode
rm -f "$R/home/root/.ssh" && mkdir -p -m 0700 "$R/home/root/.ssh"
: > "$R/home/root/.ssh/real_ak" && chmod 0600 "$R/home/root/.ssh/real_ak"
ln -s real_ak "$R/home/root/.ssh/authorized_keys"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$?" "0" "T7d: in-sandbox symlink updated"
assert_eq "$([ -L "$R/home/root/.ssh/authorized_keys" ] && echo yes || echo no)" "yes" "T7e: symlink preserved"
assert_eq "$(get_mode "$R/home/root/.ssh/real_ak")" "600" "T7f: target mode 600 (not 777)"
run_tp --root / --state-dir "$S" --check --quiet >/dev/null 2>&1
assert_eq "$?" "1" "T7g: --root / rejected"
run_tp --root "$R" --state-dir /// --check --quiet >/dev/null 2>&1
assert_eq "$?" "1" "T7h: --state-dir /// rejected (L5)"

# T8: Expired CA handling, no false-OK, far-future clock guard, and proactive 30-day warning (H8)
make_env t8
cp "${BASE}/exp_ca.pem" "$S/certs/ca.pem"
cp "${BASE}/c4_root.pem" "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
OUT8="$(run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check 2>&1)"
rc8=$?
assert_eq "$rc8" "1" "T8a: skipped expired CA in clientca-prod returns exit 1 (not false 0) (H8)"
printf '%s' "$OUT8" | grep -q 'custom anchor present.*clientca-prod' && fail "T8b: false ok" || pass "T8b: no false 'custom anchor present' message"
# Simulate far-future clock: official target cert is ALSO expired -> clock_suspect=1 -> MUST still append!
cp "${BASE}/exp_off.pem" "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet >/dev/null
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/clientca-prod.pem")" "2" "T8c: far-future clock sanity guard still restores CA (H8)"
# Proactive 30-day warning on ALREADY-PRESENT cert
cp "${BASE}/soon_ca.pem" "$S/certs/ca.pem"
cat "${BASE}/c4_root.pem" "${BASE}/soon_ca.pem" > "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
cat "${BASE}/mqtt_root.pem" "${BASE}/soon_ca.pem" > "$R/etc/mosquitto/certs/ca-chain.pem"
OUT8W="$(run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check 2>&1)"
printf '%s' "$OUT8W" | grep -q 'expires within 30 days' && pass "T8d: proactive 30-day warning fires on installed cert (H8)" || fail "T8d"

# T9: Indented PEM (M5) + symlink-aliased reload merging (M6) + multi-cert + CRLF + TRUSTED CERT
make_env t9
cat "${BASE}/custom_ca.pem" "${BASE}/custom_ca.pem" "${BASE}/custom_ca2.pem" > "$S/certs/ca.pem"
rm -f "$R/etc/openvpn/clientca-prod.pem"
# Leading 2-space indent + CRLF + TRUSTED CERTIFICATE
sed 's/^/  /; s/CERTIFICATE/TRUSTED CERTIFICATE/g' "${BASE}/c4_root.pem" | awk '{ printf "%s\r\n", $0 }' > "$R/etc/openvpn/clientca-prod.pem"
chmod 0666 "$R/etc/openvpn/clientca-prod.pem"
# Make ca-chain.pem a relative symlink alias to clientca-prod.pem (M6)
cp "${BASE}/c4_root.pem" "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
ln -sf ../../../opt/control4/etc/ssl/certs/clientca-prod.pem "$R/etc/mosquitto/certs/ca-chain.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t9.rel" --quiet
assert_eq "$?" "0" "T9a: indented PEM + multi-cert + dup + symlink alias handled (M5, M6)"
assert_eq "$(cert_count "$R/etc/openvpn/clientca-prod.pem")" "3" "T9b: 1 official + 2 unique custom certs"
has_fp "$R/etc/openvpn/clientca-prod.pem" "$FP_CA" && has_fp "$R/etc/openvpn/clientca-prod.pem" "$FP_CA2" && pass "T9c: chain certs present" || fail "T9c"
assert_eq "$(get_mode "$R/etc/openvpn/clientca-prod.pem")" "644" "T9d: world-writable cert clamped to 644"
grep -q 'mosquitto' "${BASE}/t9.rel" && grep -q 'director' "${BASE}/t9.rel" && pass "T9e: symlink-aliased row queued its reload services (M6)" || fail "T9e: $(cat "${BASE}/t9.rel")"

# T10: Strict concurrent serialization (both flock -n and BusyBox-style flock rejection -> mkdir fallback!) (C1)
make_env t10
cp "${BASE}/c4_api_2026.pem" "$R/opt/control4/etc/ssl/certs/api.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet > "${BASE}/c1.out" 2>&1 & p1=$!
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet > "${BASE}/c2.out" 2>&1 & p2=$!
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet > "${BASE}/c3.out" 2>&1 & p3=$!
wait "$p1"; r1=$?; wait "$p2"; r2=$?; wait "$p3"; r3=$?
assert_eq "${r1}:${r2}:${r3}" "0:0:0" "T10a: all 3 concurrent runs exited 0"
assert_eq "$(cat "${BASE}/c1.out" "${BASE}/c2.out" "${BASE}/c3.out" | grep -c 'RESTORED cert /opt/control4/etc/ssl/certs/api.pem')" "1" "T10b: RESTORED strictly ONCE"
# Also test fake BusyBox flock rejecting -n -> graceful fallback to mkdir lock (C1)
mkdir -p "${BASE}/fakebin"
printf '#!/bin/sh\necho "flock: unrecognized option" >&2; exit 1\n' > "${BASE}/fakebin/flock"
chmod +x "${BASE}/fakebin/flock"
cp "${BASE}/c4_api_2026.pem" "$R/opt/control4/etc/ssl/certs/api.pem"
PATH="${BASE}/fakebin:$PATH" run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet
assert_eq "$?" "0" "T10c: falls back to mkdir lock when flock fails (C1)"
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api.pem")" "2" "T10d: restored via mkdir lock fallback"

# T11: Fail-closed on corrupt source, 0-byte target, truncated PEM, invalid sshd_config + SSH still recovers
make_env t11
echo "NOT A CERT" > "$S/certs/api.pem"
cp "${BASE}/c4_api_2026.pem" "$R/opt/control4/etc/ssl/certs/api.pem"
: > "$R/etc/mosquitto/certs/ca-chain.pem"
printf '%s\n%s\n' '-----BEGIN CERTIFICATE-----' 'MIIBtruncated' > "$R/opt/control4/etc/ssl/certs/clientca-prod.pem"
printf '%s\nPermitRootLogin no\nINVALID_DIRECTIVE_BOOM yes\n' "$HOSTKEY_LINE" > "$R/etc/ssh/sshd_config"
: > "$R/home/root/.ssh/authorized_keys"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --quiet >/dev/null
assert_eq "$?" "1" "T11a: exit 1 on corrupt inputs"
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api.pem")" "1" "T11b: corrupt source left api.pem untouched"
assert_eq "$(wc -c < "$R/etc/mosquitto/certs/ca-chain.pem" | tr -d '[:space:]')" "0" "T11c: 0-byte target left untouched"
grep -q 'PermitRootLogin no' "$R/etc/ssh/sshd_config" && pass "T11d: invalid sshd_config left untouched" || fail "T11d"
assert_eq "$(wc -l < "$R/home/root/.ssh/authorized_keys" | tr -d '[:space:]')" "2" "T11e: authorized_keys still recovered"

# T12: install.sh CLI safety checks + --skip-ssh + --help
"$TEST_SH" "$INSTALLER" --state-dir '/tmp/bad dir;id' --uninstall >/dev/null 2>&1
assert_eq "$?" "1" "T12a: install.sh rejects unsafe --state-dir"
"$TEST_SH" "$INSTALLER" --state-dir '/tmp/../etc' --uninstall >/dev/null 2>&1
assert_eq "$?" "1" "T12b: install.sh rejects '..' in --state-dir"
"$TEST_SH" "$INSTALLER" --state-dir '/' --uninstall >/dev/null 2>&1
assert_eq "$?" "1" "T12c: install.sh rejects --state-dir /"
"$TEST_SH" "$INSTALLER" --purge >/dev/null 2>&1
assert_eq "$?" "1" "T12d: install.sh rejects --purge without --uninstall"
"$TEST_SH" "$INSTALLER" --ca >/dev/null 2>&1
assert_eq "$?" "1" "T12e: install.sh handles missing option value"
run_tp --help | grep -q '2  Drift detected' && pass "T12f: --help shows full exit codes" || fail "T12f"

# T12b: OS 4.3 api.pem -> api-prod.pem rename + symlink simulation (incl. expired official cert)
make_env t12_43
printf 'certs/api.pem|/opt/control4/etc/ssl/certs/api-prod.pem|0644|root:root|mosquitto-jwt-auth,broker\n' >> "$S/targets.conf"
rm -f "$R/opt/control4/etc/ssl/certs/api.pem"
cp "${BASE}/exp_off.pem" "$R/opt/control4/etc/ssl/certs/api-prod.pem"
# Case A: pre-check_client_pem (api.pem removed, only api-prod.pem exists)
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t43a.rel" --quiet >/dev/null
assert_eq "$?" "0" "T12g: OS 4.3 api-prod.pem restored before api.pem symlink exists"
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api-prod.pem")" "2" "T12h: api-prod.pem has 2 certs (official + custom)"
# Case B: post-check_client_pem (api.pem -> api-prod.pem symlink exists) -> clean no-op!
ln -s api-prod.pem "$R/opt/control4/etc/ssl/certs/api.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
assert_eq "$?" "0" "T12i: OS 4.3 api.pem -> api-prod.pem symlink passes --check with 0 drift"
# Case C: Patchman overwrites api-prod.pem while symlink exists -> restores once, preserves symlink!
cp "${BASE}/c4_api_2026.pem" "$R/opt/control4/etc/ssl/certs/api-prod.pem"
run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --reload-log "${BASE}/t43c.rel" --quiet
assert_eq "$(cert_count "$R/opt/control4/etc/ssl/certs/api-prod.pem")" "2" "T12j: api-prod.pem restored without duplication via symlink"
assert_eq "$([ -L "$R/opt/control4/etc/ssl/certs/api.pem" ] && echo yes || echo no)" "yes" "T12k: api.pem symlink preserved"

# T13: Real controller sshd_config passes --check with 5-tuple sshd -T
if [ "$USE_REAL_SSHD" -eq 1 ]; then
    make_env t13
    cp /etc/ssh/sshd_config "$R/etc/ssh/sshd_config"
    run_tp --root "$R" --state-dir "$S" --sshd-bin "$SSHD_BIN" --check --quiet
    assert_eq "$?" "0" "T13a: real controller sshd_config passes --check & 5-tuple sshd -T"
fi

# T14: v1.2.3 installer unit-ordering (cycle-free), api-prod.pem target, and LF line endings
boot_unit="$(awk '/cat > "\$boot_tmp" <<EOF/{f=1;next} /^EOF$/&&f{f=0} f' "$INSTALLER")"
wpath_unit="$(awk '/wpath_tmp=/{p=1} p && /cat <<EOF/{f=1;next} f && /^EOF$/{f=0} p && /atomic_copy.*watch\.path/{p=0} f' "$INSTALLER")"
wtmr_unit="$(awk '/cat > "\$wtmr_tmp" <<EOF/{f=1;next} /^EOF$/&&f{f=0} f' "$INSTALLER")"
assert_eq "$(printf '%s\n' "$boot_unit" | grep -q 'Before=sockets\.target paths\.target timers\.target' && echo yes || echo no)" "yes" "T14a: boot unit orders before sockets/paths/timers.target"
assert_eq "$(printf '%s\n' "$wpath_unit" | grep -q '^After=sysman\.service' && echo bad || echo ok)" "ok" "T14b: .path unit has no After=sysman.service (no paths.target cycle)"
assert_eq "$(printf '%s\n' "$wtmr_unit" | grep -q '^After=sysman\.service' && echo bad || echo ok)" "ok" "T14c: .timer unit has no After=sysman.service (no timers.target cycle)"
assert_eq "$(grep -q '|/opt/control4/etc/ssl/certs/api-prod\.pem|' "$INSTALLER" && echo yes || echo no)" "yes" "T14d: install.sh registers OS 4.3 api-prod.pem target"
crlf_found=0
for sf in "$SCRIPT" "$INSTALLER" "${SCRIPT_DIR}/test_c4_trust_persist.sh"; do
    if awk '/\r/{found=1; exit} END{exit !found}' "$sf"; then
        crlf_found=1
    fi
done
assert_eq "$crlf_found" "0" "T14e: all shell scripts use Unix LF line endings (no CRLF)"

echo ""
echo "=== RESULTS: ${PASS} passed, ${FAIL} failed ==="
[ "$FAIL" -eq 0 ]
