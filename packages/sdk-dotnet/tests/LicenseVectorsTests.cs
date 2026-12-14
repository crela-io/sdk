using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace Crela.License.Tests
{
    /// <summary>
    /// Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json, Vertrag in
    /// docs/architecture/sdk.md "Lizenzvertrag"), Ablauf wie in packages/sdk-node/src/index.test.ts.
    /// </summary>
    public class LicenseVectorsTests
    {
        private static readonly JsonElement Vectors = JsonDocument.Parse(File.ReadAllText(TestSupport.LicenseVectorsPath)).RootElement;

        public static IEnumerable<object[]> CaseIds() =>
            Vectors.GetProperty("cases").EnumerateArray().Select(c => new object[] { c.GetProperty("id").GetString() });

        [Fact]
        public void AlleFehlercodesDerVektorenSindAlsKonstanteVorhanden()
        {
            var codes = Vectors.GetProperty("codes").EnumerateArray().Select(c => c.GetString()).ToList();
            var constants = typeof(LicenseErrorCodes).GetFields().Select(f => (string)f.GetValue(null)).ToList();
            Assert.All(codes, code => Assert.Contains(code, constants));
        }

        [Fact]
        public void DieVektordateiHat34Fälle()
        {
            Assert.Equal(34, Vectors.GetProperty("cases").GetArrayLength());
        }

        [Theory]
        [MemberData(nameof(CaseIds))]
        public void GemeinsamerTestfall(string id)
        {
            var c = Vectors.GetProperty("cases").EnumerateArray().Single(x => x.GetProperty("id").GetString() == id);
            string tool = Vectors.GetProperty("tool").GetString();
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", null))
            using (new TestSupport.EnvScope("CRELA_DEV_MODE", null))
            {
                string cachePath = Path.Combine(dir.Path, tool + ".jwt");
                var cache = c.GetProperty("cache");
                if (cache.ValueKind != JsonValueKind.Null) File.WriteAllText(cachePath, cache.GetString());
                var env = c.GetProperty("env");
                if (env.ValueKind != JsonValueKind.Null) System.Environment.SetEnvironmentVariable("CRELA_LICENSE_JWT", env.GetString());

                var verifier = new LicenseVerifier(new LicenseVerifierOptions
                {
                    ToolSlug = tool,
                    MarkerToken = TestSupport.TestMarker,
                    PubkeyHex = Vectors.GetProperty("pubkey_hex").GetString(),
                    CachePath = cachePath,
                    DeviceFp = Vectors.GetProperty("device_fp").GetString(),
                });

                string result;
                LicenseClaims claims = null;
                try
                {
                    claims = verifier.Verify();
                    result = "ok";
                }
                catch (LicenseException e)
                {
                    result = e.Code;
                }

                Assert.Equal(c.GetProperty("expect").GetString(), result);
                if (c.TryGetProperty("claims", out var expected))
                {
                    Assert.False(claims.IsDev);
                    Assert.Equal(expected.GetProperty("sub").GetString(), claims.Sub);
                    Assert.Equal(expected.GetProperty("tool").GetString(), claims.Tool);
                    Assert.Equal(expected.GetProperty("fp").GetString(), claims.Fp);
                    Assert.Equal(expected.GetProperty("iat").GetInt64(), claims.Iat);
                    Assert.Equal(expected.GetProperty("exp").GetInt64(), claims.Exp);
                    Assert.Equal(expected.GetProperty("grace").GetInt64(), claims.Grace);
                }
            }
        }
    }
}
