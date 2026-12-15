#!/bin/sh
# Stage 1: install pam_rssh and its test PAM services. Does NOT change sudo.
# Run on the target Mac:  sudo sh ~/src/pam_rssh/macos/install.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/../target-vendored/release/libpam_rssh.dylib"
# Public keys allowed to approve sudo, one per line, in macos/authorized_keys.local
# (not tracked by git). Copy them from `ssh-add -L` on the machine you connect from.
LOCAL_KEYS="$HERE/authorized_keys.local"
[ -s "$LOCAL_KEYS" ] || { echo "put the allowed public key(s) in $LOCAL_KEYS" >&2; exit 1; }
KEYS=/etc/security/sudo_authorized_keys

install -d -o root -g wheel -m 0755 /usr/local/lib/pam
install -o root -g wheel -m 0444 "$SRC" /usr/local/lib/pam/pam_rssh.so
# Root-owned copy of pam_reattach, if Homebrew has it: the Homebrew copy is
# writable by the admin user, and sudo loads it as root.
REATTACH=$(ls /opt/homebrew/Cellar/pam-reattach/*/lib/pam/pam_reattach.so 2>/dev/null | tail -1 || true)
[ -n "$REATTACH" ] && install -o root -g wheel -m 0444 "$REATTACH" /usr/local/lib/pam/pam_reattach.so

umask 022
cp "$LOCAL_KEYS" "$KEYS.tmp" && chown root:wheel "$KEYS.tmp" && chmod 0644 "$KEYS.tmp" && mv "$KEYS.tmp" "$KEYS"

cat > /etc/pam.d/pam_rssh_test <<EOT
# Test service for pam_rssh (not used by sudo). Delete with uninstall.sh.
auth       sufficient     /usr/local/lib/pam/pam_rssh.so auth_key_file=$KEYS
auth       required       pam_deny.so
account    required       pam_permit.so
EOT
cat > /etc/pam.d/pam_rssh_test_missing <<EOT
# Test service: key file missing, must fall through to pam_deny.
auth       sufficient     /usr/local/lib/pam/pam_rssh.so auth_key_file=/nonexistent/keys
auth       required       pam_deny.so
account    required       pam_permit.so
EOT
chown root:wheel /etc/pam.d/pam_rssh_test /etc/pam.d/pam_rssh_test_missing
chmod 0644 /etc/pam.d/pam_rssh_test /etc/pam.d/pam_rssh_test_missing

ls -l /usr/local/lib/pam "$KEYS" /etc/pam.d/pam_rssh_test*
shasum -a 256 /usr/local/lib/pam/pam_rssh.so
echo "Stage 1 done. sudo is unchanged."
