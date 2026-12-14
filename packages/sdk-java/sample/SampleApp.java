import io.crela.license.CrelaLicense;
import io.crela.license.LicenseClaims;

/**
 * Beispiel-App für den Selbsttest des Java-SDK: eine Klasse mit dem Marker als String-Konstante, als Fat-JAR
 * zusammen mit den SDK-Klassen gepackt (KO-10 findet den Marker in der komprimierten Klasse im JAR).
 *
 * <pre>
 * javac --release 17 -d out/sdk $(find ../src/main/java -name '*.java')
 * javac --release 17 -cp out/sdk -d out/app SampleApp.java
 * jar --create --file out/sample-app.jar --main-class SampleApp -C out/sdk io -C out/app .
 * java -jar out/sample-app.jar [pubkeyHex] [marker]
 * </pre>
 *
 * Ohne Argumente gilt der Schlüssel von crela.io und der Marker unten. Exit 0 mit gültiger Lizenz, 193 (0xC1)
 * ohne gültige Lizenz, 194 (0xC2) mit einem Marker ohne {@code CRELA_SDKv2_}.
 */
public final class SampleApp {

    /** Marker aus dem Developer-Dashboard (hier ein Beispielwert). */
    static final String CRELA_MARKER = "CRELA_SDKv2_UHYHbETXI16O6CUUGUngB2h81f7Lu1KMvuqhptUl_q4";

    private SampleApp() {
    }

    public static void main(String[] args) {
        String pubkey = args.length > 0 ? args[0] : CrelaLicense.PRODUCTION_PUBKEY_HEX;
        String marker = args.length > 1 ? args[1] : CRELA_MARKER;
        long start = System.nanoTime();
        LicenseClaims claims = CrelaLicense.verifyOrExit("sample-tool", marker, pubkey);
        long micros = (System.nanoTime() - start) / 1_000;
        System.out.println("licence ok: " + claims.sub() + " for " + claims.tool() + ", verify took " + micros + " us");
    }
}
