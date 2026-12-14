package io.crela.license;

/**
 * Kindprozess für {@link ExitCodeTest}: ruft verifyOrExit auf und meldet bei Erfolg die Lizenz-ID.
 *
 * <pre>
 * ExitProbe static  &lt;slug&gt; &lt;marker&gt;
 * ExitProbe builder &lt;slug&gt; &lt;marker&gt; &lt;pubkeyHex&gt; &lt;deviceFp&gt;
 * </pre>
 */
public final class ExitProbe {

    private ExitProbe() {
    }

    public static void main(String[] args) {
        LicenseClaims c = "static".equals(args[0])
            ? CrelaLicense.verifyOrExit(args[1], args[2])
            : LicenseVerifier.builder(args[1], args[2]).pubkeyHex(args[3]).deviceFp(args[4]).build().verifyOrExit();
        System.out.println("ok " + c.sub());
    }
}
