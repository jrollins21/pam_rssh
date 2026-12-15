#!/bin/sh
# Stage 2: make sudo accept the forwarded SSH agent key. Keep a root shell open!
# Run on the target Mac:  sudo sh ~/src/pam_rssh/macos/enable.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -f /usr/local/lib/pam/pam_rssh.so ] || { echo "run install.sh first" >&2; exit 1; }
STAMP=$(date +%Y%m%d%H%M%S)
cp -p /etc/pam.d/sudo_local "/etc/pam.d/sudo_local.bak-$STAMP"

cat > /etc/sudoers.d/ssh_agent_env.tmp <<'EOT'
# Keep the (forwarded) agent socket so pam_rssh can reach it.
Defaults env_keep += "SSH_AUTH_SOCK"
EOT
chown root:wheel /etc/sudoers.d/ssh_agent_env.tmp && chmod 0440 /etc/sudoers.d/ssh_agent_env.tmp
visudo -cf /etc/sudoers.d/ssh_agent_env.tmp
mv /etc/sudoers.d/ssh_agent_env.tmp /etc/sudoers.d/ssh_agent_env

cat > /etc/pam.d/sudo_local.tmp <<'EOT'
# sudo_local: local config file which survives system update and is included for sudo
auth	optional	/usr/local/lib/pam/pam_reattach.so
auth	sufficient	/usr/local/lib/pam/pam_rssh.so auth_key_file=/etc/security/sudo_authorized_keys
auth	sufficient	pam_tid.so
auth	sufficient	/usr/local/lib/pam/pam_watchid.so.2
EOT
chown root:wheel /etc/pam.d/sudo_local.tmp && chmod 0444 /etc/pam.d/sudo_local.tmp
mv /etc/pam.d/sudo_local.tmp /etc/pam.d/sudo_local
cat /etc/pam.d/sudo_local
echo "Stage 2 done. Backup: /etc/pam.d/sudo_local.bak-$STAMP"
