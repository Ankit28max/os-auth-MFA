#include <security/pam_appl.h>
#include <security/pam_misc.h>
#include <stdio.h>

static struct pam_conv conv = {
    misc_conv,
    NULL
};

int main(int argc, char *argv[]) {
    pam_handle_t *pamh = NULL;
    int retval;
    const char *user = "testuser";

    if(argc == 2) {
        user = argv[1];
    }

    retval = pam_start("secure-auth-service", user, &conv, &pamh);

    if (retval == PAM_SUCCESS) {
        printf("PAM Started\n");
        retval = pam_authenticate(pamh, 0);
    }

    if (retval == PAM_SUCCESS) {
        printf("Authentication SUCCESS\n");
    } else {
        printf("Authentication FAILED: %s\n", pam_strerror(pamh, retval));
    }

    if (pam_end(pamh, retval) != PAM_SUCCESS) {
        pamh = NULL;
        printf("check_user: failed to release authenticator\n");
        return 1;
    }

    return (retval == PAM_SUCCESS ? 0 : 1);
}
