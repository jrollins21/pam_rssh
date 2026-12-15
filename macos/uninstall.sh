#!/bin/sh
# Remove pam_rssh from sudo and delete its files. Keeps the root-owned pam_reattach.
# Run on the target Mac:  sudo sh ~/src/pam_rssh/macos/uninstall.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
cat > /etc/pam.d/sudo_local.tmp <<'EOT'
# sudo_local: local config file which survives system update and is included for sudo
auth	optional	/usr/local/lib/pam/pam_reattach.so
auth	sufficient	pam_tid.so
auth	sufficient	/usr/local/lib/pam/pam_watchid.so.2
EOT
chown root:wheel /etc/pam.d/sudo_local.tmp && chmod 0444 /etc/pam.d/sudo_local.tmp
mv /etc/pam.d/sudo_local.tmp /etc/pam.d/sudo_local
rm -f /etc/sudoers.d/ssh_agent_env /etc/pam.d/pam_rssh_test /etc/pam.d/pam_rssh_test_missing \
      /etc/security/sudo_authorized_keys /usr/local/lib/pam/pam_rssh.so
cat /etc/pam.d/sudo_local
echo "pam_rssh removed."
