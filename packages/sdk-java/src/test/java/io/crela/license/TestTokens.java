package io.crela.license;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/** Frisches Ed25519-Schlüsselpaar und damit signierte Tokens für Tests. */
final class TestTokens {

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final String HEADER = B64.encodeToString("{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));

    private final KeyPair pair;

    TestTokens() {
        try {
            pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Roher öffentlicher Schlüssel als Hex (die letzten 32 Byte der SPKI-Kodierung). */
    String pubkeyHex() {
        byte[] spki = pair.getPublic().getEncoded();
        return HexFormat.of().formatHex(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
    }

    String token(String payloadJson) {
        String input = HEADER + "." + B64.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(pair.getPrivate());
            s.update(input.getBytes(StandardCharsets.UTF_8));
            return input + "." + B64.encodeToString(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static String payload(String tool, String fp, long exp) {
        return "{\"sub\":\"license-uuid-123\",\"tool\":\"" + tool + "\",\"fp\":\"" + fp + "\",\"iat\":1765584000,\"exp\":" + exp + ",\"grace\":604800}";
    }

    static long now() {
        return System.currentTimeMillis() / 1000;
    }
}
