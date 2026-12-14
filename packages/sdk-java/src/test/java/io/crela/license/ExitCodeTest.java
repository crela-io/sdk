package io.crela.license;

import static io.crela.license.SharedVectorsTest.TEST_MARKER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** verifyOrExit beendet den Prozess mit 0xC1 (Lizenz) oder 0xC2 (Marker); geprüft in einer eigenen JVM. */
class ExitCodeTest {

    @TempDir
    Path tmp;

    private record Result(int exit, String stdout, String stderr) {
    }

    /** Klassenordner oder JAR einer Klasse; java.class.path taugt nicht, wenn der Testlauf einen eigenen Lader nutzt. */
    private static String location(Class<?> c) {
        try {
            return Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Startet ExitProbe ohne Lizenz-Variablen und mit leerem Datenordner, damit keine echte Lizenz greift. */
    private Result run(Map<String, String> extraEnv, String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>(List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-Duser.home=" + tmp.toAbsolutePath(),
            "-cp", location(ExitProbe.class) + File.pathSeparator + location(CrelaLicense.class),
            ExitProbe.class.getName()));
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().remove("CRELA_LICENSE_JWT");
        pb.environment().remove("CRELA_DEV_MODE");
        pb.environment().put("LOCALAPPDATA", tmp.toAbsolutePath().toString());
        pb.environment().put("XDG_DATA_HOME", tmp.toAbsolutePath().toString());
        pb.environment().putAll(extraEnv);
        Process p = pb.start();
        p.getOutputStream().close();
        byte[] out = p.getInputStream().readAllBytes();
        byte[] err = p.getErrorStream().readAllBytes();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "Kindprozess hängt");
        return new Result(p.exitValue(), new String(out, StandardCharsets.UTF_8), new String(err, StandardCharsets.UTF_8));
    }

    @Test
    void markerWithoutPrefixExitsC2() throws Exception {
        Result r = run(Map.of(), "static", "my-tool", "CRELA_SDKv1_abc");
        assertEquals(0xC2, r.exit());
        assertTrue(r.stderr().contains("crela-license: invalid marker token (must start with CRELA_SDKv2_)"), r.stderr());
    }

    @Test
    void emptyMarkerExitsC2WithItsOwnDiagnosis() throws Exception {
        Result r = run(Map.of(), "static", "my-tool", "");
        assertEquals(0xC2, r.exit());
        assertTrue(r.stderr().contains("marker is empty"), r.stderr());
    }

    @Test
    void noLicenceExitsC1() throws Exception {
        Result r = run(Map.of(), "static", "my-tool", TEST_MARKER);
        assertEquals(0xC1, r.exit());
        assertTrue(r.stderr().contains("crela-license: No licence token found"), r.stderr());
        assertTrue(r.stderr().contains("Please start this app through the Crela launcher."), r.stderr());
    }

    @Test
    void validLicenceFromTheRealEnvironmentPasses() throws Exception {
        TestTokens keys = new TestTokens();
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        Result r = run(Map.of("CRELA_LICENSE_JWT", token), "builder", "my-tool", TEST_MARKER, keys.pubkeyHex(), "device-a");
        assertEquals(0, r.exit(), r.stderr());
        assertEquals("ok license-uuid-123", r.stdout().strip());
    }

    @Test
    void licenceForOtherDeviceExitsC1() throws Exception {
        TestTokens keys = new TestTokens();
        String token = keys.token(TestTokens.payload("my-tool", "device-a", TestTokens.now() + 3600));
        Result r = run(Map.of("CRELA_LICENSE_JWT", token), "builder", "my-tool", TEST_MARKER, keys.pubkeyHex(), "device-b");
        assertEquals(0xC1, r.exit());
        assertTrue(r.stderr().contains("different device"), r.stderr());
    }

    @Test
    void devModeVariableAloneDoesNotUnlock() throws Exception {
        Result r = run(Map.of("CRELA_DEV_MODE", "1"), "static", "my-tool", TEST_MARKER);
        assertEquals(0xC1, r.exit());
    }
}
