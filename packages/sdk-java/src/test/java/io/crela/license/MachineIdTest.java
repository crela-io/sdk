package io.crela.license;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Maschinen-ID wie machine-uid 0.5 im Launcher (Vertrag Punkt 6). */
class MachineIdTest {

    @TempDir
    Path tmp;

    @Test
    void parsesRegQueryOutput() {
        String out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n"
            + "    MachineGuid    REG_SZ    4c4c4544-0042-3510-8052-B4C04F4E3332\r\n\r\n";
        // Unverändert wie machine-uid, nicht kleingeschrieben wie node-machine-id.
        assertEquals("4c4c4544-0042-3510-8052-B4C04F4E3332", MachineId.parseRegQuery(out));
        assertNull(MachineId.parseRegQuery("ERROR: The system was unable to find the specified registry key or value.\r\n"));
        assertNull(MachineId.parseRegQuery("    MachineGuid    REG_SZ    \r\n"));
        assertNull(MachineId.parseRegQuery(""));
    }

    @Test
    void parsesIoregOutput() {
        String out = "+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000202, registered, matched, active, busy 0 (25 ms), retain 39>\n"
            + "    {\n"
            + "      \"IOPlatformSerialNumber\" = \"C02XXXXXXX\"\n"
            + "      \"IOPlatformUUID\" = \"8F4E2C1A-1B2C-4D5E-8F90-A1B2C3D4E5F6\"\n"
            + "    }\n";
        assertEquals("8F4E2C1A-1B2C-4D5E-8F90-A1B2C3D4E5F6", MachineId.parseIoreg(out));
        assertNull(MachineId.parseIoreg("{ \"IOPlatformSerialNumber\" = \"x\" }"));
    }

    @Test
    void linuxReadsDbusFirstThenEtc() throws IOException {
        Path dbus = tmp.resolve("dbus-machine-id");
        Path etc = tmp.resolve("etc-machine-id");
        Files.writeString(etc, "etcid\n");
        assertEquals("etcid", MachineId.readLinux(dbus, etc));
        Files.writeString(dbus, "  dbusid \n");
        assertEquals("dbusid", MachineId.readLinux(dbus, etc));
        assertNull(MachineId.readLinux(tmp.resolve("a"), tmp.resolve("b")));
    }

    /** Die öffentliche Hilfsfunktion liefert genau die Maschinen-ID, unabhängig ermittelt. */
    @Test
    void fingerprintIsTheMachineIdOfThisHost() throws Exception {
        String os = System.getProperty("os.name");
        String fp = CrelaLicense.deviceFingerprint();
        if (os.startsWith("Windows")) {
            assertEquals(powershell("(Get-ItemProperty -Path Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography).MachineGuid"), fp);
        } else if (os.startsWith("Mac")) {
            assertTrue(fp.matches("[0-9A-Fa-f-]{36}"), fp);
        } else {
            Path dbus = Path.of("/var/lib/dbus/machine-id");
            Path etc = Path.of("/etc/machine-id");
            String expected = Files.isReadable(dbus) ? Files.readString(dbus).strip()
                : Files.isReadable(etc) ? Files.readString(etc).strip() : "";
            assertEquals(expected, fp);
        }
    }

    /** Wie im Rust-SDK: ein an diese Maschine gebundenes Token besteht ohne Überschreibung des Fingerprints. */
    @Test
    void tokenBoundToThisMachinePasses() {
        String fp = CrelaLicense.deviceFingerprint();
        assumeFalse(fp.isEmpty(), "keine Maschinen-ID lesbar (z. B. Container ohne /etc/machine-id)");
        TestTokens keys = new TestTokens();
        String token = keys.token(TestTokens.payload("fp-tool", fp.toUpperCase(), TestTokens.now() + 3600));
        LicenseClaims c = LicenseVerifier.builder("fp-tool", SharedVectorsTest.TEST_MARKER)
            .pubkeyHex(keys.pubkeyHex())
            .cachePath(tmp.resolve("none.jwt"))
            .env(name -> "CRELA_LICENSE_JWT".equals(name) ? token : null)
            .build()
            .verify();
        assertFalse(c.isDev());
    }

    private static String powershell(String command) throws IOException, InterruptedException {
        Process p = new ProcessBuilder("powershell", "-NoProfile", "-NonInteractive", "-Command", command)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
        p.getOutputStream().close();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS));
        return out;
    }
}
