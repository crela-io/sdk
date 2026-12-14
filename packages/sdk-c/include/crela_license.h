/*
 * Crela License SDK - C API (crela-license-c 1.2.0, MIT)
 *
 * Required integration for tools on the Crela marketplace. The library reads
 * the licence token the Crela launcher hands to your tool (environment
 * variable CRELA_LICENSE_JWT, else the cache file
 * <DATA_LOCAL>/crela/licenses/<slug>.jwt) and verifies it offline against a
 * compiled-in Ed25519 public key. No network call happens.
 *
 * Typical use:
 *
 *     #include "crela_license.h"
 *
 *     CRELA_LICENSE_MARKER(crela_marker, "CRELA_SDKv2_...from the dashboard...");
 *
 *     int main(void) {
 *         crela_license_verify_or_exit("my-tool", crela_marker);
 *         ...
 *     }
 *
 * All strings are UTF-8 and NUL-terminated. Every function is safe to call
 * with NULL pointers (they give CRELA_LICENSE_E_INVALID_ARGUMENT) and never
 * lets a Rust panic cross the boundary (CRELA_LICENSE_E_INTERNAL).
 */
#ifndef CRELA_LICENSE_H
#define CRELA_LICENSE_H

#include <stddef.h>
#include <stdint.h>

/* Define CRELA_LICENSE_SHARED when you link the DLL on Windows. */
#if defined(_WIN32) && defined(CRELA_LICENSE_SHARED)
#define CRELA_LICENSE_API __declspec(dllimport)
#else
#define CRELA_LICENSE_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define CRELA_LICENSE_VERSION "1.2.0"

/* Every v2 marker starts with this prefix. */
#define CRELA_LICENSE_MARKER_PREFIX "CRELA_SDKv2_"

/* Exit codes of crela_license_verify_or_exit. */
#define CRELA_LICENSE_EXIT_LICENSE 0xC1 /* 193: any licence error */
#define CRELA_LICENSE_EXIT_MARKER 0xC2  /* 194: marker missing or not CRELA_SDKv2_ */

/* Return codes. 0 is success; the first seven match the codes of the shared
 * licence contract (crela_license_error_code_name gives the same strings). */
#define CRELA_LICENSE_OK 0
#define CRELA_LICENSE_E_NOT_LAUNCHED_FROM_CRELA (-1) /* no token in env var or cache file */
#define CRELA_LICENSE_E_INVALID_JWT_FORMAT (-2)      /* not three strict base64url parts, payload not an object */
#define CRELA_LICENSE_E_INVALID_SIGNATURE (-3)       /* Ed25519 check failed (also non-canonical S) */
#define CRELA_LICENSE_E_EXPIRED (-4)                 /* exp + 300 s is in the past */
#define CRELA_LICENSE_E_WRONG_TOOL (-5)              /* token issued for another tool slug */
#define CRELA_LICENSE_E_WRONG_DEVICE (-6)            /* token bound to another machine */
#define CRELA_LICENSE_E_MISSING_CLAIM (-7)           /* sub, tool, fp or exp missing or of the wrong type */
#define CRELA_LICENSE_E_INVALID_MARKER (-8)          /* marker empty or not starting with CRELA_SDKv2_ */
#define CRELA_LICENSE_E_INVALID_PUBKEY (-9)          /* public key is not 32 bytes of hex */
#define CRELA_LICENSE_E_INVALID_ARGUMENT (-10)       /* NULL where a value is required, or not UTF-8 */
#define CRELA_LICENSE_E_CLAIM_TOO_LONG (-11)         /* a claim does not fit CRELA_LICENSE_CLAIM_SIZE */
#define CRELA_LICENSE_E_INTERNAL (-12)               /* I/O error, no cache directory, internal fault */

/* Size of each string buffer in crela_license_claims, including the NUL:
 * sub, tool and fp hold at most 255 bytes. Longer claims give
 * CRELA_LICENSE_E_CLAIM_TOO_LONG (licence ids are UUIDs, machine ids are
 * 32 to 36 characters, so this never happens with tokens from crela.io). */
#define CRELA_LICENSE_CLAIM_SIZE 256

typedef struct crela_license_claims {
    char sub[CRELA_LICENSE_CLAIM_SIZE];  /* licence id */
    char tool[CRELA_LICENSE_CLAIM_SIZE]; /* tool slug */
    char fp[CRELA_LICENSE_CLAIM_SIZE];   /* device fingerprint the licence is bound to */
    uint64_t iat;                        /* issued at, Unix seconds (0 when absent) */
    uint64_t exp;                        /* expires at, Unix seconds */
    uint64_t grace;                      /* grace period in seconds (0 when absent) */
    int32_t is_dev;                      /* 1 when CRELA_DEV_MODE=1 skipped the check */
} crela_license_claims;

typedef struct crela_license_options {
    const char *tool_slug;    /* required */
    const char *marker_token; /* required, your CRELA_SDKv2_ marker */
    const char *pubkey_hex;   /* NULL: compiled-in crela.io key; else 64 hex chars (self-hosting, tests) */
    const char *cache_path;   /* NULL: <DATA_LOCAL>/crela/licenses/<slug>.jwt */
    const char *device_fp;    /* NULL: this machine's id (see crela_license_device_fingerprint) */
    int32_t allow_dev_mode;   /* nonzero: honour CRELA_DEV_MODE=1, only in a debug build of the library */
} crela_license_options;

/* Verifies the licence with production defaults: crela.io public key,
 * default cache path, this machine's id, dev mode off. Returns
 * CRELA_LICENSE_OK or a negative CRELA_LICENSE_E_* code. out_claims may be
 * NULL; on failure it is zeroed. */
CRELA_LICENSE_API int crela_license_verify(const char *tool_slug, const char *marker_token,
                                           crela_license_claims *out_claims);

/* Same check with explicit options (self-hosted Crela, tests). */
CRELA_LICENSE_API int crela_license_verify_with(const crela_license_options *opts,
                                                crela_license_claims *out_claims);

/* Call first thing in main(). Returns when the licence is valid; otherwise
 * prints an English reason to stderr and exits with
 * CRELA_LICENSE_EXIT_MARKER (marker) or CRELA_LICENSE_EXIT_LICENSE (rest). */
CRELA_LICENSE_API void crela_license_verify_or_exit(const char *tool_slug, const char *marker_token);

/* crela_license_verify_or_exit with explicit options. */
CRELA_LICENSE_API void crela_license_verify_with_or_exit(const crela_license_options *opts);

/* Name of a return code, e.g. "WRONG_DEVICE" for CRELA_LICENSE_E_WRONG_DEVICE,
 * "OK" for 0 and "UNKNOWN" for anything else. Static string, never NULL. */
CRELA_LICENSE_API const char *crela_license_error_code_name(int code);

/* Writes the machine id the licence is bound to (MachineGuid on Windows,
 * IOPlatformUUID on macOS, machine-id on Linux) into buf when it fits
 * (len > return value) and returns its length without the NUL, like
 * snprintf. 0 means the id cannot be read; the licence check then fails.
 * Call with buf = NULL, len = 0 to ask for the length. */
CRELA_LICENSE_API size_t crela_license_device_fingerprint(char *buf, size_t len);

/* Age signal from the Crela launcher (California Digital Age Assurance Act),
 * read from CRELA_AGE_SIGNAL. NONE: no signal (no OS answer, or not started
 * by the launcher). */
#define CRELA_LICENSE_AGE_NONE 0
#define CRELA_LICENSE_AGE_UNDER_13 1
#define CRELA_LICENSE_AGE_13_15 2
#define CRELA_LICENSE_AGE_16_17 3
#define CRELA_LICENSE_AGE_18_PLUS 4
CRELA_LICENSE_API int crela_license_age_signal(void);

#ifdef __cplusplus
}
#endif

/*
 * CRELA_LICENSE_MARKER(name, "CRELA_SDKv2_...") defines the per-tool marker
 * as a const char array at file scope, once per program. The Crela review
 * looks for this string in your binary (KO-10), so it must survive
 * optimisation even if nothing referenced it: GCC and Clang get
 * __attribute__((used)) (plus retain where available, which survives
 * --gc-sections), MSVC gets __declspec(selectany) and a /include linker
 * directive, which survives /OPT:REF. Pass the array to
 * crela_license_verify_or_exit; that reference keeps it as well.
 * Do not name it CRELA_SDK_MARKER: the library exports a symbol of that name.
 */
#if defined(_MSC_VER)
#if defined(_M_IX86)
#define CRELA_LICENSE__INCLUDE(name) __pragma(comment(linker, "/include:_" #name))
#else
#define CRELA_LICENSE__INCLUDE(name) __pragma(comment(linker, "/include:" #name))
#endif
#ifdef __cplusplus
#define CRELA_LICENSE__LINKAGE extern "C"
#else
#define CRELA_LICENSE__LINKAGE extern
#endif
#define CRELA_LICENSE_MARKER(name, value)                                                          \
    CRELA_LICENSE__INCLUDE(name)                                                                   \
    CRELA_LICENSE__LINKAGE __declspec(selectany) const char name[] = value
#else
#if defined(__has_attribute)
#if __has_attribute(retain)
#define CRELA_LICENSE__KEEP __attribute__((used, retain))
#endif
#endif
#ifndef CRELA_LICENSE__KEEP
#define CRELA_LICENSE__KEEP __attribute__((used))
#endif
#define CRELA_LICENSE_MARKER(name, value) CRELA_LICENSE__KEEP static const char name[] = value
#endif

#endif /* CRELA_LICENSE_H */
