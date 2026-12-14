using System.Numerics;
using System.Security.Cryptography;

namespace Crela.License
{
    /// <summary>
    /// Ed25519-Prüfung nach RFC 8032 Abschnitt 5.1.7, eng an der Python-Referenz aus Abschnitt 6.
    /// Eigene Umsetzung, weil netstandard2.0 (und damit Unity) kein Ed25519 mitbringt und die
    /// Bibliothek ohne NuGet-Abhängigkeit auskommen soll. Geprüft wird ohne Kofaktor
    /// ([S]B == R + [k]A, wie ed25519-dalek verify_strict); S muss kleiner als L sein, eine
    /// nicht-kanonische Signatur ist damit ungültig. Nur öffentliche Daten, daher ohne
    /// Schutz gegen Zeitmessung.
    /// </summary>
    internal static class Ed25519
    {
        private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D = Mod(-121665 * Inverse(121666));
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
        private static readonly Point B = BasePoint();

        private struct Point
        {
            internal BigInteger X, Y, Z, T;

            internal Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
            {
                X = x;
                Y = y;
                Z = z;
                T = t;
            }
        }

        internal static bool IsValidPublicKey(byte[] publicKey)
        {
            Point unused;
            return publicKey != null && publicKey.Length == 32 && TryDecompress(publicKey, out unused);
        }

        internal static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey == null || publicKey.Length != 32 || signature == null || signature.Length != 64) return false;
            Point a, r;
            if (!TryDecompress(publicKey, out a) || !TryDecompress(signature, out r)) return false;
            BigInteger s = FromLittleEndian(signature, 32, 32);
            if (s >= L) return false;

            byte[] hash;
            // SHA512Managed statt SHA512.Create(): kein Nachschlagen über CryptoConfig, das unter
            // IL2CPP mit Code-Stripping fehlschlagen kann.
            using (var sha = new SHA512Managed())
            {
                var input = new byte[64 + message.Length];
                System.Buffer.BlockCopy(signature, 0, input, 0, 32);
                System.Buffer.BlockCopy(publicKey, 0, input, 32, 32);
                System.Buffer.BlockCopy(message, 0, input, 64, message.Length);
                hash = sha.ComputeHash(input);
            }
            BigInteger k = FromLittleEndian(hash, 0, 64) % L;

            return PointEqual(Multiply(s, B), Add(r, Multiply(k, a)));
        }

        private static BigInteger Mod(BigInteger x)
        {
            BigInteger r = x % P;
            return r.Sign < 0 ? r + P : r;
        }

        private static BigInteger Inverse(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);

        private static BigInteger FromLittleEndian(byte[] bytes, int offset, int count)
        {
            // Ein zusätzliches Null-Byte am Ende hält den Wert positiv (BigInteger ist Zweierkomplement).
            var buffer = new byte[count + 1];
            System.Buffer.BlockCopy(bytes, offset, buffer, 0, count);
            return new BigInteger(buffer);
        }

        private static Point Add(Point p, Point q)
        {
            BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X));
            BigInteger b = Mod((p.Y + p.X) * (q.Y + q.X));
            BigInteger c = Mod(2 * p.T * q.T * D);
            BigInteger d = Mod(2 * p.Z * q.Z);
            BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
            return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Point Multiply(BigInteger s, Point p)
        {
            var q = new Point(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
            while (s.Sign > 0)
            {
                if (!s.IsEven) q = Add(q, p);
                p = Add(p, p);
                s >>= 1;
            }
            return q;
        }

        private static bool PointEqual(Point p, Point q) =>
            Mod(p.X * q.Z - q.X * p.Z).IsZero && Mod(p.Y * q.Z - q.Y * p.Z).IsZero;

        /// <summary>x aus y und Vorzeichenbit (RFC 8032 5.1.3); false bei y &gt;= p oder ohne Lösung.</summary>
        private static bool TryRecoverX(BigInteger y, int sign, out BigInteger x)
        {
            x = BigInteger.Zero;
            if (y >= P) return false;
            BigInteger x2 = Mod((y * y - 1) * Inverse(D * y * y + 1));
            if (x2.IsZero) return sign == 0;
            x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (!Mod(x * x - x2).IsZero) x = Mod(x * SqrtM1);
            if (!Mod(x * x - x2).IsZero) return false;
            if ((int)(x & 1) != sign) x = P - x;
            return true;
        }

        /// <summary>Liest die ersten 32 Byte als Punkt (RFC 8032 5.1.3).</summary>
        private static bool TryDecompress(byte[] bytes, out Point point)
        {
            point = default(Point);
            BigInteger y = FromLittleEndian(bytes, 0, 32);
            int sign = (int)(y >> 255);
            y &= (BigInteger.One << 255) - 1;
            BigInteger x;
            if (!TryRecoverX(y, sign, out x)) return false;
            point = new Point(x, y, BigInteger.One, Mod(x * y));
            return true;
        }

        private static Point BasePoint()
        {
            BigInteger y = Mod(4 * Inverse(5));
            BigInteger x;
            TryRecoverX(y, 0, out x);
            return new Point(x, y, BigInteger.One, Mod(x * y));
        }
    }
}
