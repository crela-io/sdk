package io.crela.license;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * Verifies the licence JWT the Crela launcher hands to your tool, offline against an Ed25519 public key.
 *
 * <pre>{@code
 * LicenseClaims claims = LicenseVerifier.builder("my-tool", MARKER).build().verifyOrExit();
 * }</pre>
 *
 * <p>Order of the checks: dev mode (only when enabled), token from {@code CRELA_LICENSE_JWT} or the cache
 * file {@code <DATA_LOCAL>/crela/licenses/<slug>.jwt}, format, signature, claims, tool, expiry, device.
 */
public final class LicenseVerifier {

    private static final long SKEW_SECONDS = 300; // 5 Minuten Toleranz für abweichende Uhren
    private static final long DEV_LIFETIME_SECONDS = 86_400;

    private final String toolSlug;
    private final PublicKey pubkey;
    private final Path cachePath;
    private final boolean allowDevMode;
    private final String deviceFp;
    private final UnaryOperator<String> env;

    private LicenseVerifier(Builder b, PublicKey pubkey) {
        this.toolSlug = b.toolSlug;
        this.pubkey = pubkey;
        this.cachePath = b.cachePath;
        this.allowDevMode = b.allowDevMode;
        this.deviceFp = b.deviceFp;
        this.env = b.env;
    }

    /**
     * Starts a verifier for one tool.
     *
     * @param toolSlug    the tool slug; must match the {@code tool} claim of the licence
     * @param markerToken the marker from the developer dashboard, starting with {@code CRELA_SDKv2_}; keep it
     *                    as a string constant in your own code so the review finds it in the JAR (KO-10)
     * @return the builder
     */
    public static Builder builder(String toolSlug, String markerToken) {
        return new Builder(toolSlug, markerToken);
    }

    /**
     * Verifies the licence.
     *
     * @return the verified claims
     * @throws LicenseException when there is no valid licence for this tool on this device
     */
    public LicenseClaims verify() {
        if (allowDevMode && "1".equals(env.apply("CRELA_DEV_MODE"))) {
            long now = nowSeconds();
            return new LicenseClaims("dev-mode", toolSlug, "dev-fingerprint", now, now + DEV_LIFETIME_SECONDS, DEV_LIFETIME_SECONDS, true);
        }

        LicenseClaims claims = verifyJwt(resolveToken());

        if (!claims.tool().equals(toolSlug)) {
            throw new LicenseException("WRONG_TOOL", "Licence was issued for \"" + claims.tool() + "\", expected \"" + toolSlug + "\"");
        }
        if (claims.exp() + SKEW_SECONDS < nowSeconds()) {
            throw new LicenseException("EXPIRED", "Licence has expired");
        }
        // Gerätebindung: Sonst ließe sich ein gültiges Token auf beliebig viele Rechner kopieren. Fail-closed,
        // wenn die Maschinen-ID nicht lesbar ist; ein vom Launcher gestartetes Tool hat immer eine.
        String localFp = deviceFp != null ? deviceFp : MachineId.get();
        if (localFp == null || localFp.isEmpty() || !localFp.equalsIgnoreCase(claims.fp())) {
            throw new LicenseException("WRONG_DEVICE", "Licence is bound to a different device (it was copied from another machine)");
        }
        return claims;
    }

    /**
     * Verifies the licence; on failure writes the reason to stderr and exits with {@code 0xC1}.
     *
     * @return the verified claims
     */
    public LicenseClaims verifyOrExit() {
        try {
            return verify();
        } catch (LicenseException e) {
            System.err.println("crela-license: " + e.getMessage());
            System.err.println("Please start this app through the Crela launcher.");
            System.exit(0xC1);
            throw e;
        }
    }

    private String resolveToken() {
        String fromEnv = env.apply("CRELA_LICENSE_JWT");
        if (fromEnv != null && !fromEnv.isEmpty()) {
            return fromEnv;
        }
        String cached = readCacheFile();
        if (cached != null) {
            return cached;
        }
        throw new LicenseException("NOT_LAUNCHED_FROM_CRELA",
            "No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.");
    }

    private String readCacheFile() {
        Path path = cachePath != null
            ? cachePath
            : dataLocalDir(System.getProperty("os.name", ""), env, System.getProperty("user.home", ""))
                .resolve("crela").resolve("licenses").resolve(toolSlug + ".jwt");
        try {
            String raw = new String(Files.readAllBytes(path), StandardCharsets.UTF_8).strip();
            return raw.isEmpty() ? null : raw;
        } catch (IOException | RuntimeException e) {
            // Fehlende oder unlesbare Datei zählt wie keine Lizenz (wie im Node-SDK).
            return null;
        }
    }

    /** Lokaler Datenordner wie {@code dirs::data_local_dir()} im Launcher. */
    static Path dataLocalDir(String osName, UnaryOperator<String> env, String home) {
        if (osName.startsWith("Windows")) {
            String local = env.apply("LOCALAPPDATA");
            return local != null && !local.isEmpty() ? Path.of(local) : Path.of(home, "AppData", "Local");
        }
        if (osName.startsWith("Mac")) {
            return Path.of(home, "Library", "Application Support");
        }
        String xdg = env.apply("XDG_DATA_HOME");
        return xdg != null && !xdg.isEmpty() && Path.of(xdg).isAbsolute() ? Path.of(xdg) : Path.of(home, ".local", "share");
    }

    private LicenseClaims verifyJwt(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new LicenseException("INVALID_JWT_FORMAT", "Malformed licence token");
        }
        byte[] payload;
        byte[] signature;
        try {
            payload = decodeBase64Url(parts[1]);
            signature = decodeBase64Url(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new LicenseException("INVALID_JWT_FORMAT", "Licence token is not valid base64");
        }
        if (signature.length != 64) {
            throw new LicenseException("INVALID_JWT_FORMAT", "Licence signature has wrong length: " + signature.length);
        }
        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8);
        if (!Ed25519.verify(pubkey, signingInput, signature)) {
            throw new LicenseException("INVALID_SIGNATURE", "Licence signature could not be verified");
        }

        Object parsed;
        try {
            parsed = Json.parse(StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(payload))
                .toString());
        } catch (CharacterCodingException | IllegalArgumentException e) {
            throw new LicenseException("INVALID_JWT_FORMAT", "Licence payload is not valid JSON");
        }
        if (!(parsed instanceof Map<?, ?> raw)) {
            throw new LicenseException("INVALID_JWT_FORMAT", "Licence payload is not a JSON object");
        }

        // Vertrag Punkt 4: sub, tool, fp nicht leere Strings, exp nicht negative ganze Zahl; iat und grace mit
        // fehlendem oder falschem Typ zählen als 0, weitere Claims werden ignoriert.
        String sub = requireString(raw, "sub");
        String tool = requireString(raw, "tool");
        String fp = requireString(raw, "fp");
        Long exp = unsignedInt(raw.get("exp"));
        if (exp == null) {
            throw new LicenseException("MISSING_CLAIM", "Licence claim \"exp\" is missing or not a non-negative integer");
        }
        Long iat = unsignedInt(raw.get("iat"));
        Long grace = unsignedInt(raw.get("grace"));
        return new LicenseClaims(sub, tool, fp, iat == null ? 0 : iat, exp, grace == null ? 0 : grace, false);
    }

    /** Strenges Base64url ohne Polsterzeichen (Vertrag Punkt 3); der JDK-Decoder allein nähme {@code =} an. */
    static byte[] decodeBase64Url(String s) {
        if (s.length() % 4 == 1) {
            throw new IllegalArgumentException("not base64url");
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("not base64url");
            }
        }
        return Base64.getUrlDecoder().decode(s);
    }

    private static String requireString(Map<?, ?> raw, String key) {
        if (raw.get(key) instanceof String v && !v.isEmpty()) {
            return v;
        }
        throw new LicenseException("MISSING_CLAIM", "Licence claim \"" + key + "\" is missing or not a string");
    }

    private static Long unsignedInt(Object v) {
        return v instanceof Long l && l >= 0 ? l : null;
    }

    private static long nowSeconds() {
        return System.currentTimeMillis() / 1000;
    }

    /** Options for {@link LicenseVerifier}. */
    public static final class Builder {

        private final String toolSlug;
        private final String markerToken;
        private String pubkeyHex = CrelaLicense.PRODUCTION_PUBKEY_HEX;
        private Path cachePath;
        private boolean allowDevMode;
        private String deviceFp;
        private UnaryOperator<String> env = System::getenv;

        private Builder(String toolSlug, String markerToken) {
            this.toolSlug = toolSlug;
            this.markerToken = markerToken;
        }

        /**
         * Ed25519 public key as 64 hex characters. Defaults to the crela.io production key; override it only
         * for a self-hosted Crela instance or for tests.
         *
         * @param pubkeyHex the raw 32-byte key as hex
         * @return this builder
         */
        public Builder pubkeyHex(String pubkeyHex) {
            this.pubkeyHex = pubkeyHex;
            return this;
        }

        /**
         * Overrides the cache file (default {@code <DATA_LOCAL>/crela/licenses/<slug>.jwt}).
         *
         * @param cachePath the file the launcher writes the token to
         * @return this builder
         */
        public Builder cachePath(Path cachePath) {
            this.cachePath = cachePath;
            return this;
        }

        /**
         * Honours {@code CRELA_DEV_MODE=1}, which skips the check. Off by default; never enable it in a build
         * you ship, or every user can bypass the licence with an environment variable.
         *
         * @param allowDevMode true for local development only
         * @return this builder
         */
        public Builder allowDevMode(boolean allowDevMode) {
            this.allowDevMode = allowDevMode;
            return this;
        }

        /**
         * Overrides the local device fingerprint (tests only). Production reads the machine id, the same value
         * the launcher writes into the licence.
         *
         * @param deviceFp the fingerprint to compare the {@code fp} claim with
         * @return this builder
         */
        public Builder deviceFp(String deviceFp) {
            this.deviceFp = deviceFp;
            return this;
        }

        /** Umgebungsvariablen für Tests, Java kann sie im laufenden Prozess nicht setzen. */
        Builder env(UnaryOperator<String> env) {
            this.env = env;
            return this;
        }

        /**
         * Builds the verifier.
         *
         * @return the verifier
         * @throws LicenseException {@code INVALID_MARKER} for a marker without {@code CRELA_SDKv2_},
         *                          {@code MISSING_CLAIM} without a tool slug, {@code INVALID_PUBKEY} for a
         *                          malformed key
         */
        public LicenseVerifier build() {
            if (toolSlug == null || toolSlug.isEmpty()) {
                throw new LicenseException("MISSING_CLAIM", "toolSlug is required");
            }
            if (markerToken == null || !markerToken.startsWith(CrelaLicense.MARKER_PREFIX)) {
                throw new LicenseException("INVALID_MARKER", "markerToken must start with \"" + CrelaLicense.MARKER_PREFIX + "\"");
            }
            return new LicenseVerifier(this, Ed25519.publicKey(pubkeyHex));
        }
    }
}
