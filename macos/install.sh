#!/bin/sh
# Stage 1: install pam_rssh and its test PAM services. Does NOT change sudo.
# Run on Rhodes:  sudo sh ~/src/pam_rssh/macos/install.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/../target-vendored/release/libpam_rssh.dylib"
KEY='ssh-ed25519 AAAA...your-public-key... comment'
KEYS=/etc/security/sudo_authorized_keys

install -d -o root -g wheel -m 0755 /usr/local/lib/pam
install -o root -g wheel -m 0444 "$SRC" /usr/local/lib/pam/pam_rssh.so
# Root-owned copy of pam_reattach (the Homebrew one is writable by jrollins).
install -o root -g wheel -m 0444 /opt/homebrew/Cellar/pam-reattach/1.3/lib/pam/pam_reattach.so /usr/local/lib/pam/pam_reattach.so

umask 022
printf '%s\n' "$KEY" > "$KEYS.tmp" && chown root:wheel "$KEYS.tmp" && chmod 0644 "$KEYS.tmp" && mv "$KEYS.tmp" "$KEYS"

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
