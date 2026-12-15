#!/bin/sh
# End-to-end tests through macOS PAM, run as you (no root). Needs install.sh.
# Run from Carmen with the 1Password agent forwarded:
#   ssh -o ForwardAgent="~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock" rhodes sh src/pam_rssh/macos/test.sh
HERE=$(cd "$(dirname "$0")" && pwd)
T="$HERE/pamtest"
[ -x "$T" ] || xcrun clang -Wall -O2 -o "$T" "$HERE/pamtest.c" -lpam || exit 1
fail=0
check() { # name expected-code command...
  name=$1; want=$2; shift 2
  out=$("$@" 2>&1 | tail -1); got=${out%% *}
  if [ "$got" = "$want" ]; then echo "PASS $name: $out"; else echo "FAIL $name: wanted $want, got: $out"; fail=1; fi
}
FWD=${SSH_AUTH_SOCK:-}
# 0 = PAM_SUCCESS, 9 = PAM_AUTH_ERR (fell through to pam_deny)
check "forwarded 1Password key accepted"  0 env SSH_AUTH_SOCK="$FWD" "$T" pam_rssh_test
check "no agent socket falls through"      9 env -u SSH_AUTH_SOCK "$T" pam_rssh_test
check "bad socket path falls through"      9 env SSH_AUTH_SOCK=/nonexistent/sock "$T" pam_rssh_test
check "missing key file falls through"     9 env SSH_AUTH_SOCK="$FWD" "$T" pam_rssh_test_missing
TMP=$(mktemp -d); ssh-keygen -q -t ed25519 -N '' -f "$TMP/k"
eval "$(ssh-agent -a "$TMP/agent" -s)" >/dev/null; ssh-add -q "$TMP/k" 2>/dev/null
check "unauthorized key falls through"     9 env SSH_AUTH_SOCK="$TMP/agent" "$T" pam_rssh_test
kill "$SSH_AGENT_PID"; rm -rf "$TMP"
[ $fail = 0 ] && echo "ALL PASSED" || { echo "SOME FAILED"; exit 1; }
