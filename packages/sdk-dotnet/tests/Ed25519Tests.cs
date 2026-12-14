using System;
using System.Diagnostics;
using System.Linq;
using System.Numerics;
using Xunit;
using Xunit.Abstractions;

namespace Crela.License.Tests
{
    public class Ed25519Tests
    {
        private readonly ITestOutputHelper _output;

        public Ed25519Tests(ITestOutputHelper output) => _output = output;

        // RFC 8032 Abschnitt 7.1, TEST 1 bis 3: öffentlicher Schlüssel, Nachricht, Signatur.
        public static readonly object[][] Rfc8032 =
        {
            new object[] { "TEST 1", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
            new object[] { "TEST 2", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
            new object[] { "TEST 3", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" },
        };

        private static byte[] Hex(string hex) =>
            Enumerable.Range(0, hex.Length / 2).Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();

        [Theory]
        [MemberData(nameof(Rfc8032))]
        public void Rfc8032SignaturWirdAngenommen(string name, string pub, string msg, string sig)
        {
            Assert.True(Ed25519.Verify(Hex(pub), Hex(msg), Hex(sig)), name);
        }

        [Theory]
        [MemberData(nameof(Rfc8032))]
        public void VeränderteNachrichtWirdAbgelehnt(string name, string pub, string msg, string sig)
        {
            var changed = Hex(msg).Concat(new byte[] { 0x01 }).ToArray();
            Assert.False(Ed25519.Verify(Hex(pub), changed, Hex(sig)), name);
        }

        [Theory]
        [MemberData(nameof(Rfc8032))]
        public void VerändertesRWirdAbgelehnt(string name, string pub, string msg, string sig)
        {
            var s = Hex(sig);
            s[0] ^= 0x01;
            Assert.False(Ed25519.Verify(Hex(pub), Hex(msg), s), name);
        }

        [Theory]
        [MemberData(nameof(Rfc8032))]
        public void FremderSchlüsselWirdAbgelehnt(string name, string pub, string msg, string sig)
        {
            string other = (string)Rfc8032.First(r => (string)r[1] != pub)[1];
            Assert.False(Ed25519.Verify(Hex(other), Hex(msg), Hex(sig)), name);
        }

        [Fact]
        public void NichtKanonischesSWirdAbgelehnt()
        {
            // S + L ist mathematisch dieselbe Signatur, muss aber abgelehnt werden (RFC 8032 5.1.7).
            var row = Rfc8032[0];
            var sig = Hex((string)row[3]);
            var l = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
            var s = new BigInteger(sig.Skip(32).Concat(new byte[] { 0 }).ToArray()) + l;
            var sBytes = s.ToByteArray();
            var forged = sig.Take(32).Concat(sBytes.Concat(new byte[32]).Take(32)).ToArray();
            Assert.False(Ed25519.Verify(Hex((string)row[1]), Hex((string)row[2]), forged));
        }

        [Fact]
        public void PunktMitYNichtKleinerPWirdNichtDekodiert()
        {
            // y = p (2^255 - 19) ist eine nicht-kanonische Kodierung von y = 0.
            var p = BigInteger.Pow(2, 255) - 19;
            var bytes = p.ToByteArray().Concat(new byte[32]).Take(32).ToArray();
            Assert.False(Ed25519.IsValidPublicKey(bytes));
            var row = Rfc8032[0];
            Assert.False(Ed25519.Verify(bytes, Hex((string)row[2]), Hex((string)row[3])));
        }

        [Fact]
        public void PunktOhneLösungWirdNichtDekodiert()
        {
            // y = 2 liegt nicht auf der Kurve (x^2 hat keine Wurzel mod p).
            var bytes = new byte[32];
            bytes[0] = 2;
            Assert.False(Ed25519.IsValidPublicKey(bytes));
            Assert.True(Ed25519.IsValidPublicKey(Hex((string)Rfc8032[0][1])));
        }

        [Fact]
        public void FalscheLängenWerdenAbgelehnt()
        {
            var row = Rfc8032[0];
            Assert.False(Ed25519.Verify(Hex((string)row[1]).Take(31).ToArray(), Hex((string)row[2]), Hex((string)row[3])));
            Assert.False(Ed25519.Verify(Hex((string)row[1]), Hex((string)row[2]), Hex((string)row[3]).Take(63).ToArray()));
            Assert.False(Ed25519.IsValidPublicKey(new byte[31]));
        }

        [Fact]
        public void EinePrüfungDauertDeutlichUnter200Millisekunden()
        {
            var row = Rfc8032[2];
            byte[] pub = Hex((string)row[1]), msg = Hex((string)row[2]), sig = Hex((string)row[3]);
            Assert.True(Ed25519.Verify(pub, msg, sig));
            const int runs = 10;
            var sw = Stopwatch.StartNew();
            for (int i = 0; i < runs; i++) Assert.True(Ed25519.Verify(pub, msg, sig));
            double ms = sw.Elapsed.TotalMilliseconds / runs;
            _output.WriteLine($"Ed25519.Verify: {ms:F1} ms je Prüfung ({System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription})");
            Assert.True(ms < 100, $"{ms:F1} ms je Prüfung");
        }
    }
}
