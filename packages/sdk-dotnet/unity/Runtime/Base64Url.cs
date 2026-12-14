using System;

namespace Crela.License
{
    /// <summary>Strenges Base64url ohne Polsterzeichen (Lizenzvertrag Punkt 3).</summary>
    internal static class Base64Url
    {
        /// <summary>Wirft FormatException bei fremden Zeichen, Polsterzeichen oder Länge % 4 == 1.</summary>
        internal static byte[] Decode(string s)
        {
            if (s.Length % 4 == 1) throw new FormatException("not base64url");
            var output = new byte[s.Length * 3 / 4];
            int buffer = 0, bits = 0, n = 0;
            foreach (char ch in s)
            {
                int v;
                if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
                else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
                else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
                else if (ch == '-') v = 62;
                else if (ch == '_') v = 63;
                else throw new FormatException("not base64url");
                buffer = (buffer << 6) | v;
                bits += 6;
                if (bits >= 8)
                {
                    bits -= 8;
                    output[n++] = (byte)(buffer >> bits);
                    buffer &= (1 << bits) - 1;
                }
            }
            return output;
        }
    }
}
