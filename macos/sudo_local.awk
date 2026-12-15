# Rewrite sudo_local: one pam_rssh line before the first `auth sufficient`
# line, and (if reattach is set) the Homebrew pam_reattach path replaced by
# the root-owned copy. Running it twice gives the same file.
/pam_rssh\.so/ { next }
reattach && /\/opt\/homebrew\/.*pam_reattach\.so/ { sub(/[^ \t]*pam_reattach\.so/, "/usr/local/lib/pam/pam_reattach.so") }
!done && $1 == "auth" && $2 == "sufficient" { print rssh; done = 1 }
{ print }
END { if (!done) print rssh }
