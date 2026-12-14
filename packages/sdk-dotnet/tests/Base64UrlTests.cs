using System;
using System.Text;
using Xunit;

namespace Crela.License.Tests
{
    public class Base64UrlTests
    {
        [Theory]
        [InlineData("", "")]
        [InlineData("Zg", "f")]
        [InlineData("Zm8", "fo")]
        [InlineData("Zm9v", "foo")]
        [InlineData("Zm9vYg", "foob")]
        public void DekodiertOhnePolsterzeichen(string input, string expected)
        {
            Assert.Equal(expected, Encoding.ASCII.GetString(Base64Url.Decode(input)));
        }

        [Fact]
        public void DekodiertDieUrlZeichen()
        {
            Assert.Equal(new byte[] { 0xfb, 0xff, 0xbf }, Base64Url.Decode("-_-_"));
        }

        [Theory]
        [InlineData("Zg==")] // Polsterzeichen
        [InlineData("+/+/")] // Standard-Base64-Alphabet
        [InlineData("Zm9vY")] // Länge % 4 == 1
        [InlineData("Zm 9v")] // Leerzeichen
        [InlineData("Zm9v\n")]
        [InlineData("Zm9ä")] // Zeichen außerhalb ASCII
        public void LehntAllesAndereAb(string input)
        {
            Assert.Throws<FormatException>(() => Base64Url.Decode(input));
        }

        [Fact]
        public void DekodiertEineSignaturVon64Byte()
        {
            var bytes = new byte[64];
            for (int i = 0; i < 64; i++) bytes[i] = (byte)(i * 7);
            string encoded = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            Assert.Equal(bytes, Base64Url.Decode(encoded));
        }
    }
}
