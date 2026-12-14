package io.crela.license;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

/** Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json, Lizenzvertrag in docs/architecture/sdk.md). */
class SharedVectorsTest {

    static final Path VECTORS = Path.of("../../shared/license.vectors.json");
    static final String TEST_MARKER = "CRELA_SDKv2_dGVzdC1tYXJrZXItZm9yLXRoZS1qYXZhLXNkay10ZXN0cw";

    @TempDir
    Path tmp;

    @SuppressWarnings("unchecked")
    static Map<String, Object> vectors() throws IOException {
        return (Map<String, Object>) Json.parse(Files.readString(VECTORS, StandardCharsets.UTF_8));
    }

    @TestFactory
    @SuppressWarnings("unchecked")
    Stream<DynamicTest> sharedLicenseVectors() throws IOException {
        Map<String, Object> v = vectors();
        String tool = (String) v.get("tool");
        String pubkey = (String) v.get("pubkey_hex");
        String deviceFp = (String) v.get("device_fp");
        List<Object> cases = (List<Object>) v.get("cases");
        assertEquals(34, cases.size(), "Anzahl der gemeinsamen Testfälle");

        return cases.stream().map(o -> (Map<String, Object>) o).map(c -> DynamicTest.dynamicTest((String) c.get("id"), () -> {
            Path dir = Files.createTempDirectory(tmp, "case-");
            Path cache = dir.resolve(tool + ".jwt");
            if (c.get("cache") != null) {
                Files.writeString(cache, (String) c.get("cache"), StandardCharsets.UTF_8);
            }
            String env = (String) c.get("env");
            LicenseVerifier verifier = LicenseVerifier.builder(tool, TEST_MARKER)
                .pubkeyHex(pubkey)
                .cachePath(cache)
                .deviceFp(deviceFp)
                .env(name -> "CRELA_LICENSE_JWT".equals(name) ? env : null)
                .build();

            String got;
            LicenseClaims claims = null;
            try {
                claims = verifier.verify();
                got = "ok";
            } catch (LicenseException e) {
                got = e.code();
            }
            assertEquals(c.get("expect"), got);

            if (c.containsKey("claims")) {
                assertNotNull(claims);
                assertFalse(claims.isDev());
                Map<String, Object> have = new LinkedHashMap<>();
                have.put("sub", claims.sub());
                have.put("tool", claims.tool());
                have.put("fp", claims.fp());
                have.put("iat", claims.iat());
                have.put("exp", claims.exp());
                have.put("grace", claims.grace());
                assertEquals(c.get("claims"), have);
            }
        }));
    }
}
