#!/bin/sh
# Remove pam_rssh from sudo and delete its files. Leaves the rest of
# sudo_local (and the root-owned pam_reattach path) as it is.
# Run on the target Mac:  sudo sh ~/src/pam_rssh/macos/uninstall.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
L=/etc/pam.d/sudo_local
if [ -f "$L" ]; then
  grep -v 'pam_rssh\.so' "$L" > "$L.tmp" || true
  chown root:wheel "$L.tmp" && chmod 0444 "$L.tmp" && mv "$L.tmp" "$L"
  cat "$L"
fi
rm -f /etc/sudoers.d/ssh_agent_env /etc/pam.d/pam_rssh_test /etc/pam.d/pam_rssh_test_missing \
      /etc/security/sudo_authorized_keys /usr/local/lib/pam/pam_rssh.so
echo "pam_rssh removed."
