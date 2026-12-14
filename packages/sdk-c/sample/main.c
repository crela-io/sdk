/*
 * Minimal tool with the Crela licence check.
 *
 *   cmake -S sample -B build/sample && cmake --build build/sample --config Release
 *
 * CRELA_SAMPLE_TEST_PUBKEY (CMake option SAMPLE_TEST_PUBKEY) is only for the
 * self-test of this repository: it verifies against a test key instead of the
 * crela.io key. A real tool never sets it.
 */
#include <stdio.h>

#include "crela_license.h"

#ifndef CRELA_SAMPLE_MARKER
#define CRELA_SAMPLE_MARKER "CRELA_SDKv2_Y3JlbGEtYy1zYW1wbGU"
#endif

/* Your marker from the developer dashboard, once per program. */
CRELA_LICENSE_MARKER(crela_marker, CRELA_SAMPLE_MARKER);

int main(void) {
#ifdef CRELA_SAMPLE_TEST_PUBKEY
    crela_license_options opts = {0};
    opts.tool_slug = "crela-c-sample";
    opts.marker_token = crela_marker;
    opts.pubkey_hex = CRELA_SAMPLE_TEST_PUBKEY;
    crela_license_verify_with_or_exit(&opts);
#else
    /* First thing in main: exits with 0xC1 / 0xC2 when the licence or marker is bad. */
    crela_license_verify_or_exit("crela-c-sample", crela_marker);
#endif

    printf("licence ok, age signal %d\n", crela_license_age_signal());
    return 0;
}
