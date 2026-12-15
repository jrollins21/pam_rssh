/* Run one PAM authentication through macOS OpenPAM and report the result.
 * usage: pamtest <service> [user]
 * Prompts are answered with an error, so no password can satisfy it: a module
 * either succeeds on its own or the stack falls through. */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pwd.h>

static int noconv(int n, const struct pam_message **m, struct pam_response **r, void *d) {
    (void)d;
    for (int i = 0; i < n; i++)
        if (m[i]->msg_style == PAM_TEXT_INFO || m[i]->msg_style == PAM_ERROR_MSG)
            fprintf(stderr, "pam says: %s\n", m[i]->msg);
        else
            return PAM_CONV_ERR;
    *r = calloc((size_t)n, sizeof(struct pam_response));
    return *r ? PAM_SUCCESS : PAM_BUF_ERR;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s service [user]\n", argv[0]); return 2; }
    const char *user = argc > 2 ? argv[2] : getpwuid(getuid())->pw_name;
    struct pam_conv conv = { noconv, NULL };
    pam_handle_t *h = NULL;
    int rc = pam_start(argv[1], user, &conv, &h);
    if (rc == PAM_SUCCESS) rc = pam_authenticate(h, 0);
    printf("%d %s\n", rc, pam_strerror(h, rc));
    pam_end(h, rc);
    return rc == PAM_SUCCESS ? 0 : 1;
}
