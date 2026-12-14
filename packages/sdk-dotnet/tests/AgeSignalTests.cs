using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace Crela.License.Tests
{
    /// <summary>Altersignal (California Digital Age Assurance Act), gemeinsame Vektoren mit Launcher, Node- und Rust-SDK.</summary>
    public class AgeSignalTests
    {
        private static readonly JsonElement Vectors = JsonDocument.Parse(File.ReadAllText(TestSupport.AgeSignalVectorsPath)).RootElement;
        private static string EnvName => Vectors.GetProperty("env").GetString();

        [Fact]
        public void LiefertDieAltersgruppeDieDerLauncherSetzt()
        {
            var brackets = Vectors.GetProperty("brackets").EnumerateArray().Select(b => b.GetString()).ToList();
            Assert.Equal(brackets, CrelaLicense.AgeBrackets);
            foreach (string bracket in brackets)
            {
                using (new TestSupport.EnvScope(EnvName, bracket))
                    Assert.Equal(bracket, CrelaLicense.AgeSignal());
            }
        }

        [Theory]
        [InlineData("none")]
        [InlineData(null)]
        [InlineData("21")]
        [InlineData("18-PLUS")]
        public void LiefertNullOhneSignal(string value)
        {
            Assert.Equal("none", Vectors.GetProperty("none").GetString());
            using (new TestSupport.EnvScope(EnvName, value))
                Assert.Null(CrelaLicense.AgeSignal());
        }
    }
}
