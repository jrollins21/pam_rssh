#!/bin/sh
# Stage 2: make sudo accept a forwarded SSH agent key. Keep a root shell open!
# Edits /etc/pam.d/sudo_local in place: adds the pam_rssh line before the
# first `auth sufficient` line, and points pam_reattach at the root-owned copy.
# Run on the target Mac:  sudo sh ~/src/pam_rssh/macos/enable.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -f /usr/local/lib/pam/pam_rssh.so ] || { echo "run install.sh first" >&2; exit 1; }
L=/etc/pam.d/sudo_local
RSSH='auth	sufficient	/usr/local/lib/pam/pam_rssh.so auth_key_file=/etc/security/sudo_authorized_keys'
[ -f "$L" ] || cp /etc/pam.d/sudo_local.template "$L"
cp -p "$L" "$L.bak-$(date +%Y%m%d%H%M%S)"

cat > /etc/sudoers.d/ssh_agent_env.tmp <<'EOT'
# Keep the (forwarded) agent socket so pam_rssh can reach it.
Defaults env_keep += "SSH_AUTH_SOCK"
EOT
chown root:wheel /etc/sudoers.d/ssh_agent_env.tmp && chmod 0440 /etc/sudoers.d/ssh_agent_env.tmp
visudo -cf /etc/sudoers.d/ssh_agent_env.tmp
mv /etc/sudoers.d/ssh_agent_env.tmp /etc/sudoers.d/ssh_agent_env

REATTACH=; [ -f /usr/local/lib/pam/pam_reattach.so ] && REATTACH=1
awk -v rssh="$RSSH" -v reattach="$REATTACH" -f "$(dirname "$0")/sudo_local.awk" "$L" > "$L.tmp"
chown root:wheel "$L.tmp" && chmod 0444 "$L.tmp" && mv "$L.tmp" "$L"
cat "$L"
echo "Stage 2 done. Backup next to $L."
