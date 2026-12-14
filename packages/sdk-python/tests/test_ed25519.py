"""Ed25519-Prüfung nach RFC 8032: Testvektoren aus Abschnitt 7.1, strenge Ablehnung und Laufzeit."""

import time
import unittest

from crela_license import _ed25519_verify

_L = 2**252 + 27742317777372353535851937790883648493
_P = 2**255 - 19

# RFC 8032, Abschnitt 7.1, TEST 1 bis 3: (öffentlicher Schlüssel, Nachricht, Signatur).
RFC_8032_TESTS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def _vector(index):
    pub, msg, sig = RFC_8032_TESTS[index]
    return bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig)


class Rfc8032Test(unittest.TestCase):
    def test_rfc_vectors_verify(self):
        for index in range(len(RFC_8032_TESTS)):
            with self.subTest(test=index + 1):
                pub, msg, sig = _vector(index)
                self.assertTrue(_ed25519_verify(pub, msg, sig))

    def test_changed_message_is_rejected(self):
        for index in range(len(RFC_8032_TESTS)):
            with self.subTest(test=index + 1):
                pub, msg, sig = _vector(index)
                self.assertFalse(_ed25519_verify(pub, msg + b"x", sig))

    def test_changed_signature_is_rejected(self):
        pub, msg, sig = _vector(1)
        for position in (0, 31, 32, 63):
            with self.subTest(byte=position):
                changed = bytearray(sig)
                changed[position] ^= 0x01
                self.assertFalse(_ed25519_verify(pub, msg, bytes(changed)))

    def test_other_key_is_rejected(self):
        _, msg, sig = _vector(0)
        other_pub, _, _ = _vector(1)
        self.assertFalse(_ed25519_verify(other_pub, msg, sig))

    def test_non_canonical_s_is_rejected(self):
        # S + L ist mathematisch dieselbe Signatur; RFC 8032 verlangt S < L.
        pub, msg, sig = _vector(0)
        s = int.from_bytes(sig[32:], "little")
        self.assertLess(s + _L, 2**256)
        self.assertFalse(_ed25519_verify(pub, msg, sig[:32] + (s + _L).to_bytes(32, "little")))

    def test_r_with_y_not_below_p_is_rejected(self):
        pub, msg, sig = _vector(0)
        self.assertFalse(_ed25519_verify(pub, msg, _P.to_bytes(32, "little") + sig[32:]))

    def test_public_key_with_y_not_below_p_is_rejected(self):
        _, msg, sig = _vector(0)
        self.assertFalse(_ed25519_verify(_P.to_bytes(32, "little"), msg, sig))

    def test_wrong_lengths_are_rejected(self):
        pub, msg, sig = _vector(0)
        self.assertFalse(_ed25519_verify(pub[:31], msg, sig))
        self.assertFalse(_ed25519_verify(pub, msg, sig[:63]))

    def test_one_verify_is_well_under_200_ms(self):
        pub, msg, sig = _vector(2)
        runs = 5
        start = time.perf_counter()
        for _ in range(runs):
            self.assertTrue(_ed25519_verify(pub, msg, sig))
        per_verify = (time.perf_counter() - start) / runs
        print("\nEd25519 verify: %.1f ms" % (per_verify * 1000))
        self.assertLess(per_verify, 0.2)


if __name__ == "__main__":
    unittest.main()
