package io.crela.license;

/**
 * Successfully verified licence claims.
 *
 * @param sub   licence id (UUID)
 * @param tool  tool slug
 * @param fp    device fingerprint the licence is bound to
 * @param iat   issued at, Unix seconds (0 when missing)
 * @param exp   expires at, Unix seconds
 * @param grace grace period in seconds (0 when missing)
 * @param isDev true when {@code CRELA_DEV_MODE=1} skipped the verification (dev mode enabled explicitly)
 */
public record LicenseClaims(String sub, String tool, String fp, long iat, long exp, long grace, boolean isDev) {
}
