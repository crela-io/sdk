package io.crela.license;

import static io.crela.license.SharedVectorsTest.TEST_MARKER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LicenseVerifierTest {

    @TempDir
    Path tmp;

    private final TestTokens keys = new TestTokens();

    private static UnaryOperator<String> env(Map<String, String> values) {
        return values::get;
    }

    private LicenseVerifier.Builder verifier(String slug, Map<String, String> envValues) {
        return LicenseVerifier.builder(slug, TEST_MARKER)
            .pubkeyHex(keys.pubkeyHex())
            .cachePath(tmp.resolve("none.jwt"))
            .deviceFp("device-a")
            .env(env(envValues));
    }

    private static String code(Runnable r) {
        return assertThrows(LicenseException.class, r::run).code();
    }

    @Test
    void markerWithoutPrefixIsRejected() {
        assertEquals("INVALID_MARKER", code(() -> LicenseVerifier.builder("my-tool", "CRELA_SDKv1_abc").build()));
        assertEquals("INVALID_MARKER", code(() -> LicenseVerifier.builder("my-tool", "").build()));
        assertEquals("INVALID_MARKER", code(() -> LicenseVerifier.builder("my-tool", null).build()));
    }

    @Test
    void toolSlugIsRequired() {
        assertEquals("MISSING_CLAIM", code(() -> LicenseVerifier.builder("", TEST_MARKER).build()));
        assertEquals("MISSING_CLAIM", code(() -> LicenseVerifier.builder(null, TEST_MARKER).build()));
    }

    @Test
    void malformedPubkeyIsRejectedAtBuild() {
        assertEquals("INVALID_PUBKEY", code(() -> LicenseVerifier.builder("my-tool", TEST_MARKER).pubkeyHex("abc").build()));
    }

    @Test
    void defaultPubkeyIsTheProductionKey() {
        assertEquals("c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231", CrelaLicense.PRODUCTION_PUBKEY_HEX);
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        LicenseVerifier v = LicenseVerifier.builder("my-tool", TEST_MARKER)
            .cachePath(tmp.resolve("none.jwt"))
            .deviceFp("device-a")
            .env(env(Map.of("CRELA_LICENSE_JWT", token)))
            .build();
        assertEquals("INVALID_SIGNATURE", code(v::verify));
    }

    @Test
    void validTokenFromEnv() {
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        LicenseClaims c = verifier("my-tool", Map.of("CRELA_LICENSE_JWT", token)).build().verify();
        assertEquals("license-uuid-123", c.sub());
        assertEquals("my-tool", c.tool());
        assertFalse(c.isDev());
    }

    @Test
    void wrongToolNamesBothSlugs() {
        String token = keys.token(TestTokens.payload("other-tool", "device-a", TestTokens.now() + 3600));
        LicenseException e = assertThrows(LicenseException.class, () -> verifier("my-tool", Map.of("CRELA_LICENSE_JWT", token)).build().verify());
        assertEquals("WRONG_TOOL", e.code());
        assertEquals("Licence was issued for \"other-tool\", expected \"my-tool\"", e.getMessage());
    }

    @Test
    void expiryAllowsFiveMinutesOfClockSkew() {
        String withinSkew = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() - 60));
        verifier("my-tool", Map.of("CRELA_LICENSE_JWT", withinSkew)).build().verify();

        String expired = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() - 1000));
        assertEquals("EXPIRED", code(() -> verifier("my-tool", Map.of("CRELA_LICENSE_JWT", expired)).build().verify()));
    }

    @Test
    void copiedTokenOnOtherDeviceIsRejected() {
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        LicenseException e = assertThrows(LicenseException.class,
            () -> verifier("my-tool", Map.of("CRELA_LICENSE_JWT", token)).deviceFp("device-b").build().verify());
        assertEquals("WRONG_DEVICE", e.code());
        assertEquals("Licence is bound to a different device (it was copied from another machine)", e.getMessage());
    }

    @Test
    void unreadableDeviceIdIsWrongDevice() {
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        assertEquals("WRONG_DEVICE", code(() -> verifier("my-tool", Map.of("CRELA_LICENSE_JWT", token)).deviceFp("").build().verify()));
    }

    @Test
    void noTokenMessageMatchesTheOtherSdks() {
        LicenseException e = assertThrows(LicenseException.class, () -> verifier("my-tool", Map.of()).build().verify());
        assertEquals("NOT_LAUNCHED_FROM_CRELA", e.code());
        assertEquals("No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.", e.getMessage());
    }

    @Test
    void unreadableCacheFileCountsAsMissing() throws IOException {
        Path dir = Files.createDirectory(tmp.resolve("my-tool.jwt"));
        assertEquals("NOT_LAUNCHED_FROM_CRELA", code(() -> verifier("my-tool", Map.of()).cachePath(dir).build().verify()));
    }

    @Test
    void devModeIsOffByDefault() {
        assertEquals("NOT_LAUNCHED_FROM_CRELA", code(() -> verifier("my-tool", Map.of("CRELA_DEV_MODE", "1")).build().verify()));
    }

    @Test
    void devModeNeedsExplicitOptInAndTheValueOne() {
        LicenseClaims c = verifier("my-tool", Map.of("CRELA_DEV_MODE", "1")).allowDevMode(true).build().verify();
        assertTrue(c.isDev());
        assertEquals("my-tool", c.tool());
        assertEquals("dev-mode", c.sub());
        assertEquals(86_400, c.grace());
        assertTrue(Math.abs(c.exp() - (TestTokens.now() + 86_400)) < 5);

        assertEquals("NOT_LAUNCHED_FROM_CRELA",
            code(() -> verifier("my-tool", Map.of("CRELA_DEV_MODE", "true")).allowDevMode(true).build().verify()));
    }

    @Test
    void defaultCacheFileUnderDataLocalDir() throws IOException {
        String os = System.getProperty("os.name");
        org.junit.jupiter.api.Assumptions.assumeFalse(os.startsWith("Mac"), "macOS nimmt ~/Library/Application Support");
        Path file = tmp.resolve("crela").resolve("licenses").resolve("my-tool.jwt");
        Files.createDirectories(file.getParent());
        Files.writeString(file, keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600)) + "\r\n");
        String dir = tmp.toAbsolutePath().toString();
        LicenseClaims c = LicenseVerifier.builder("my-tool", TEST_MARKER)
            .pubkeyHex(keys.pubkeyHex())
            .deviceFp("device-a")
            .env(env(Map.of("LOCALAPPDATA", dir, "XDG_DATA_HOME", dir)))
            .build()
            .verify();
        assertEquals("my-tool", c.tool());
    }

    @Test
    void dataLocalDirPerOperatingSystem() {
        String home = Path.of("home", "felix").toAbsolutePath().toString();
        String abs = Path.of("xdg").toAbsolutePath().toString();
        assertEquals(Path.of("C:\\Users\\f\\AppData\\Local"),
            LicenseVerifier.dataLocalDir("Windows 11", env(Map.of("LOCALAPPDATA", "C:\\Users\\f\\AppData\\Local")), home));
        assertEquals(Path.of(home, "AppData", "Local"), LicenseVerifier.dataLocalDir("Windows 11", env(Map.of()), home));
        assertEquals(Path.of(home, "Library", "Application Support"), LicenseVerifier.dataLocalDir("Mac OS X", env(Map.of()), home));
        assertEquals(Path.of(abs), LicenseVerifier.dataLocalDir("Linux", env(Map.of("XDG_DATA_HOME", abs)), home));
        // Wie dirs/directories im Launcher: leer oder relativ zählt nicht.
        assertEquals(Path.of(home, ".local", "share"), LicenseVerifier.dataLocalDir("Linux", env(Map.of("XDG_DATA_HOME", "")), home));
        assertEquals(Path.of(home, ".local", "share"), LicenseVerifier.dataLocalDir("Linux", env(Map.of("XDG_DATA_HOME", "rel/dir")), home));
    }

    @Test
    void strictBase64Url() {
        assertEquals(0, LicenseVerifier.decodeBase64Url("").length);
        assertEquals("hi", new String(LicenseVerifier.decodeBase64Url("aGk")));
        assertEquals(3, LicenseVerifier.decodeBase64Url("-_-_").length);
        for (String bad : new String[] {"aGk=", "a+b/", "abcde", "ab c", "ab.c", "äb"}) {
            assertThrows(IllegalArgumentException.class, () -> LicenseVerifier.decodeBase64Url(bad), bad);
        }
    }
}
