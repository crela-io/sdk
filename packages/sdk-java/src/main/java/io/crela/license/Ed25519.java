package io.crela.license;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * Ed25519 über das JDK (seit Java 15, Anbieter SunEC). Das JDK lehnt eine nicht-kanonische Signatur
 * (S nicht kleiner als die Gruppenordnung) selbst ab ("s is too large"), geprüft mit dem Testfall
 * {@code non_canonical_signature} auf Java 17 und 25; eine eigene Prüfung ist daher nicht nötig.
 */
final class Ed25519 {

    /** DER-Präfix einer SubjectPublicKeyInfo für Ed25519; danach folgen die 32 Byte des Schlüssels. */
    private static final byte[] SPKI_PREFIX = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private Ed25519() {
    }

    /** Öffentlicher Schlüssel aus 64 Hex-Zeichen, sonst {@code INVALID_PUBKEY}. */
    static PublicKey publicKey(String hex) {
        if (hex == null || !hex.matches("[0-9a-fA-F]{64}")) {
            throw new LicenseException("INVALID_PUBKEY", "Ed25519 public key is missing or malformed");
        }
        byte[] spki = new byte[SPKI_PREFIX.length + 32];
        System.arraycopy(SPKI_PREFIX, 0, spki, 0, SPKI_PREFIX.length);
        for (int i = 0; i < 32; i++) {
            spki[SPKI_PREFIX.length + i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (NoSuchAlgorithmException e) {
            throw new LicenseException("INVALID_PUBKEY",
                "Ed25519 is not available in this Java runtime (a jlink image on Java 17 to 21 needs the module jdk.crypto.ec)");
        } catch (GeneralSecurityException e) {
            throw new LicenseException("INVALID_PUBKEY", "Ed25519 public key is missing or malformed");
        }
    }

    /** Prüft die Signatur; jeder Fehler des Anbieters zählt als ungültig (fail-closed). */
    static boolean verify(PublicKey key, byte[] message, byte[] signature) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }
}
