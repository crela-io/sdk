package io.crela.license;

/**
 * Licence check failed. {@link #code()} is the same error code as in the Node and Rust SDKs:
 * {@code NOT_LAUNCHED_FROM_CRELA}, {@code INVALID_JWT_FORMAT}, {@code INVALID_SIGNATURE}, {@code EXPIRED},
 * {@code WRONG_TOOL}, {@code WRONG_DEVICE}, {@code MISSING_CLAIM}, {@code INVALID_PUBKEY} or
 * {@code INVALID_MARKER}.
 */
public final class LicenseException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Fehlercode, identisch mit den gemeinsamen Testfällen. */
    private final String code;

    LicenseException(String code, String message) {
        super(message);
        this.code = code;
    }

    /**
     * Machine-readable error code.
     *
     * @return the error code, for example {@code WRONG_DEVICE}
     */
    public String code() {
        return code;
    }
}
