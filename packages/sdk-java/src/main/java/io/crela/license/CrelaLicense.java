package io.crela.license;

import java.util.Optional;
import java.util.function.UnaryOperator;

/**
 * Crela License SDK for Java, JavaFX, LibGDX and Swing.
 *
 * <p>Required integration for tools on the Crela marketplace (paid and free). The SDK reads a JWT signed by
 * Crela, handed over by the launcher in the environment variable {@code CRELA_LICENSE_JWT} or a cache file,
 * and verifies it offline against a compiled-in Ed25519 public key. No network call happens.
 *
 * <pre>{@code
 * public final class Main {
 *     // From the developer dashboard; the review looks for this string in your JAR (KO-10).
 *     static final String CRELA_MARKER = "CRELA_SDKv2_...";
 *
 *     public static void main(String[] args) {
 *         CrelaLicense.verifyOrExit("my-tool", CRELA_MARKER);
 *         // start your app
 *     }
 * }
 * }</pre>
 */
public final class CrelaLicense {

    /** Prefix of every v2 marker. */
    public static final String MARKER_PREFIX = "CRELA_SDKv2_";

    /** Public key of crela.io (the {@code x} of the production signing key, as 32-byte hex). */
    public static final String PRODUCTION_PUBKEY_HEX = "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231";

    private CrelaLicense() {
    }

    /**
     * Verifies the licence against the crela.io key and exits on failure: {@code 0xC2} for a missing or
     * malformed marker, {@code 0xC1} for every licence error. The reason goes to stderr.
     *
     * @param toolSlug    the tool slug
     * @param markerToken the marker constant from your code
     * @return the verified claims
     */
    public static LicenseClaims verifyOrExit(String toolSlug, String markerToken) {
        return verifyOrExit(toolSlug, markerToken, PRODUCTION_PUBKEY_HEX);
    }

    /**
     * Like {@link #verifyOrExit(String, String)} with a different public key (self-hosted Crela, tests).
     *
     * @param toolSlug    the tool slug
     * @param markerToken the marker constant from your code
     * @param pubkeyHex   Ed25519 public key as 64 hex characters
     * @return the verified claims
     */
    public static LicenseClaims verifyOrExit(String toolSlug, String markerToken, String pubkeyHex) {
        // Der Marker steht vor allem für KO-10 im Code; hier nur prüfen, ob überhaupt ein brauchbarer da ist.
        if (markerToken == null || markerToken.isEmpty()) {
            exit(0xC2, "marker is empty. Copy the marker from the developer dashboard into a string constant in your code"
                + " - without it the review rejects the upload (KO-10).");
        } else if (!markerToken.startsWith(MARKER_PREFIX)) {
            exit(0xC2, "invalid marker token (must start with " + MARKER_PREFIX + ")");
        }
        LicenseVerifier verifier;
        try {
            verifier = LicenseVerifier.builder(toolSlug, markerToken).pubkeyHex(pubkeyHex).build();
        } catch (LicenseException e) {
            exit(0xC1, e.getMessage());
            throw e;
        }
        return verifier.verifyOrExit();
    }

    /**
     * The device id the licence is bound to (the {@code fp} claim): MachineGuid on Windows, IOPlatformUUID on
     * macOS, machine-id on Linux.
     *
     * @return the id, or an empty string when it cannot be read (the licence check then fails)
     */
    public static String deviceFingerprint() {
        String id = MachineId.get();
        return id == null ? "" : id;
    }

    /**
     * Age signal from the Crela Launcher (California Digital Age Assurance Act, in force from January 1, 2027).
     * The launcher asks the operating system for the age bracket of the device's primary user and hands the
     * latest answer to your tool at every start in {@code CRELA_AGE_SIGNAL}. Call this when your tool starts.
     *
     * @return the bracket, or empty when there is no signal: the operating system gave none (Linux, Windows
     *         without the age API, no age on the account), or the tool was not started by the launcher
     */
    public static Optional<AgeBracket> ageSignal() {
        return ageSignal(System::getenv);
    }

    static Optional<AgeBracket> ageSignal(UnaryOperator<String> env) {
        return AgeBracket.fromSignal(env.apply("CRELA_AGE_SIGNAL"));
    }

    private static void exit(int status, String message) {
        System.err.println("crela-license: " + message);
        System.exit(status);
    }
}
