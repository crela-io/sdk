package io.crela.license;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.PublicKey;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

/** Ed25519 über das JDK: RFC 8032 Abschnitt 7.1, TEST 1 bis 3. */
class Ed25519Test {

    private static final HexFormat HEX = HexFormat.of();

    @ParameterizedTest(name = "RFC 8032 TEST {0}")
    @CsvSource({
        "1, d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a, '', "
            + "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        "2, 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c, 72, "
            + "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        "3, fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025, af82, "
            + "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    })
    void rfc8032(int test, String pub, String msg, String sig) {
        PublicKey key = Ed25519.publicKey(pub);
        byte[] message = HEX.parseHex(msg);
        byte[] signature = HEX.parseHex(sig);
        assertTrue(Ed25519.verify(key, message, signature), "TEST " + test);

        byte[] other = new byte[message.length + 1];
        System.arraycopy(message, 0, other, 0, message.length);
        assertFalse(Ed25519.verify(key, other, signature), "veränderte Nachricht, TEST " + test);

        byte[] flipped = signature.clone();
        flipped[0] ^= 1;
        assertFalse(Ed25519.verify(key, message, flipped), "veränderte Signatur, TEST " + test);
    }

    /** S + L ist dieselbe Signatur in nicht-kanonischer Form und muss abgelehnt werden (Vertrag Punkt 3). */
    @Test
    void nonCanonicalSIsRejected() {
        PublicKey key = Ed25519.publicKey("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] sig = HEX.parseHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        BigInteger order = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
        BigInteger s = littleEndian(sig, 32, 32).add(order);
        byte[] nonCanonical = sig.clone();
        byte[] be = s.toByteArray();
        for (int i = 0; i < 32; i++) {
            nonCanonical[32 + i] = i < be.length ? be[be.length - 1 - i] : 0;
        }
        assertFalse(Ed25519.verify(key, new byte[0], nonCanonical));
    }

    @Test
    void wrongLengthIsRejectedWithoutException() {
        PublicKey key = Ed25519.publicKey("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assertFalse(Ed25519.verify(key, new byte[0], new byte[63]));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abcd", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511", "z75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a00"})
    void malformedPublicKeyIsInvalidPubkey(String hex) {
        LicenseException e = assertThrows(LicenseException.class, () -> Ed25519.publicKey(hex));
        assertEquals("INVALID_PUBKEY", e.code());
    }

    @Test
    void uppercaseHexIsAccepted() {
        PublicKey key = Ed25519.publicKey("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A");
        byte[] sig = HEX.parseHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assertTrue(Ed25519.verify(key, new byte[0], sig));
    }

    private static BigInteger littleEndian(byte[] b, int off, int len) {
        byte[] be = new byte[len];
        for (int i = 0; i < len; i++) {
            be[i] = b[off + len - 1 - i];
        }
        return new BigInteger(1, be);
    }
}
