package io.crela.license;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/**
 * Maschinen-ID genau wie das Rust-Crate machine-uid 0.5, das der Launcher in den {@code fp}-Claim schreibt:
 * Windows {@code MachineGuid} (64-Bit-Ansicht der Registry), Linux {@code /var/lib/dbus/machine-id}, sonst
 * {@code /etc/machine-id}, macOS {@code IOPlatformUUID} aus {@code ioreg}. Der Wert bleibt unverändert, nur
 * Leerraum am Rand fällt weg.
 */
final class MachineId {

    private static final long TIMEOUT_SECONDS = 10;

    private MachineId() {
    }

    /** Die ID dieses Rechners oder {@code null}, wenn sie sich nicht lesen lässt. */
    static String get() {
        String os = System.getProperty("os.name", "");
        String id;
        if (os.startsWith("Windows")) {
            // Java hat keine Registry-API; reg.exe liest mit /reg:64 wie machine-uid die 64-Bit-Ansicht,
            // auch aus einer 32-Bit-JVM.
            String root = System.getenv("SystemRoot");
            String reg = Path.of(root == null || root.isEmpty() ? "C:\\Windows" : root, "System32", "reg.exe").toString();
            id = parseRegQuery(run(reg, "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid", "/reg:64"));
        } else if (os.startsWith("Mac")) {
            id = parseIoreg(run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"));
        } else if (os.startsWith("Linux")) {
            id = readLinux(Path.of("/var/lib/dbus/machine-id"), Path.of("/etc/machine-id"));
        } else {
            id = null;
        }
        return id == null || id.isEmpty() ? null : id;
    }

    /** Wert von {@code MachineGuid} aus der Ausgabe von {@code reg query}. */
    static String parseRegQuery(String output) {
        if (output == null) {
            return null;
        }
        for (String line : output.split("\\R")) {
            String[] cols = line.strip().split("\\s+");
            if (cols.length == 3 && cols[0].equalsIgnoreCase("MachineGuid") && cols[1].equals("REG_SZ")) {
                return cols[2];
            }
        }
        return null;
    }

    /** Wie {@code extract_id} in machine-uid: Teil nach dem letzten '=', ohne Anführungszeichen und Leerraum. */
    static String parseIoreg(String output) {
        if (output == null) {
            return null;
        }
        for (String line : output.split("\n")) {
            if (line.contains("IOPlatformUUID")) {
                String value = line.substring(line.lastIndexOf('=') + 1);
                return value.replaceAll("^[\"\\s]+|[\"\\s]+$", "");
            }
        }
        return null;
    }

    /** Erste Datei, falls lesbar, sonst die zweite; {@code null}, wenn keine lesbar ist. */
    static String readLinux(Path dbus, Path etc) {
        for (Path p : new Path[] {dbus, etc}) {
            try {
                return Files.readString(p, StandardCharsets.UTF_8).strip();
            } catch (IOException | RuntimeException e) {
                // Nächste Quelle versuchen, wie machine-uid.
            }
        }
        return null;
    }

    private static String run(String... command) {
        try {
            Process p = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            p.getOutputStream().close();
            byte[] out;
            try (InputStream in = p.getInputStream()) {
                out = in.readAllBytes();
            }
            if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return null;
            }
            return p.exitValue() == 0 ? new String(out, StandardCharsets.UTF_8) : null;
        } catch (IOException | RuntimeException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }
}
