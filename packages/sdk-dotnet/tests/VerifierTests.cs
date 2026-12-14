using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using Xunit;

namespace Crela.License.Tests
{
    public class VerifierTests
    {
        private static readonly JsonElement Vectors = JsonDocument.Parse(File.ReadAllText(TestSupport.LicenseVectorsPath)).RootElement;

        private static string Token(string id) =>
            Vectors.GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("id").GetString() == id).GetProperty("env").GetString();

        private static LicenseVerifierOptions Options(string cachePath, string deviceFp = null) => new LicenseVerifierOptions
        {
            ToolSlug = Vectors.GetProperty("tool").GetString(),
            MarkerToken = TestSupport.TestMarker,
            PubkeyHex = Vectors.GetProperty("pubkey_hex").GetString(),
            CachePath = cachePath,
            DeviceFp = deviceFp ?? Vectors.GetProperty("device_fp").GetString(),
        };

        private static LicenseException Fails(Func<object> action) => Assert.Throws<LicenseException>(action);

        [Fact]
        public void ProduktionsschluesselIstDerStandard()
        {
            Assert.Equal("c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231", CrelaLicense.ProductionPubkeyHex);
            Assert.Equal("CRELA_SDKv2_", CrelaLicense.MarkerPrefix);
            Assert.Equal(0xC1, CrelaLicense.ExitCodeLicense);
            Assert.Equal(0xC2, CrelaLicense.ExitCodeMarker);
            Assert.Equal("1.2.0", CrelaLicense.Version);

            // Ein mit dem Testschlüssel signiertes Token besteht gegen den Produktionsschlüssel nicht.
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("valid")))
            {
                var options = Options(Path.Combine(dir.Path, "x.jwt"));
                options.PubkeyHex = null;
                Assert.Equal(LicenseErrorCodes.InvalidSignature, Fails(() => new LicenseVerifier(options).Verify()).Code);
            }
        }

        [Theory]
        [InlineData("")]
        [InlineData("CRELA_SDKv1_abc")]
        [InlineData("crela_sdkv2_abc")]
        [InlineData(null)]
        public void FalscherMarkerIstInvalidMarker(string marker)
        {
            var options = Options(null);
            options.MarkerToken = marker;
            Assert.Equal(LicenseErrorCodes.InvalidMarker, Fails(() => new LicenseVerifier(options)).Code);
        }

        [Fact]
        public void FehlenderSlugIstMissingClaim()
        {
            var options = Options(null);
            options.ToolSlug = "";
            Assert.Equal(LicenseErrorCodes.MissingClaim, Fails(() => new LicenseVerifier(options)).Code);
        }

        [Theory]
        [InlineData("abc")]
        [InlineData("zz6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a821023")]
        [InlineData("0200000000000000000000000000000000000000000000000000000000000000")] // kein Punkt der Kurve
        public void UngültigerSchlüsselIstInvalidPubkey(string hex)
        {
            var options = Options(null);
            options.PubkeyHex = hex;
            Assert.Equal(LicenseErrorCodes.InvalidPubkey, Fails(() => new LicenseVerifier(options)).Code);
        }

        [Fact]
        public void SchlüsselInGroßbuchstabenWirdAngenommen()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("valid")))
            {
                var options = Options(Path.Combine(dir.Path, "x.jwt"));
                options.PubkeyHex = options.PubkeyHex.ToUpperInvariant();
                Assert.Equal("license-vector-1", new LicenseVerifier(options).Verify().Sub);
            }
        }

        [Fact]
        public void DevModusNurMitAusdrücklicherFreischaltung()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", null))
            using (new TestSupport.EnvScope("CRELA_DEV_MODE", "1"))
            {
                var options = Options(Path.Combine(dir.Path, "x.jwt"));
                Assert.Equal(LicenseErrorCodes.NotLaunchedFromCrela, Fails(() => new LicenseVerifier(options).Verify()).Code);

                options.AllowDevMode = true;
                var claims = new LicenseVerifier(options).Verify();
                Assert.True(claims.IsDev);
                Assert.Equal("dev-mode", claims.Sub);
                Assert.Equal(options.ToolSlug, claims.Tool);
                Assert.Equal(claims.Iat + 86400, claims.Exp);
            }
        }

        [Fact]
        public void DevModusVerlangtGenauDenWert1()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", null))
            using (new TestSupport.EnvScope("CRELA_DEV_MODE", "true"))
            {
                var options = Options(Path.Combine(dir.Path, "x.jwt"));
                options.AllowDevMode = true;
                Assert.Equal(LicenseErrorCodes.NotLaunchedFromCrela, Fails(() => new LicenseVerifier(options).Verify()).Code);
            }
        }

        [Fact]
        public void FehlermeldungenSindEnglischUndNennenDenGrund()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("wrong_tool")))
            {
                var e = Fails(() => new LicenseVerifier(Options(Path.Combine(dir.Path, "x.jwt"))).Verify());
                Assert.Equal(LicenseErrorCodes.WrongTool, e.Code);
                Assert.Equal("Licence was issued for a different tool (expected: vector-tool, found: other-tool)", e.Message);
            }
        }

        [Fact]
        public void LeereGeräteIdIstWrongDevice()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("valid")))
            {
                var e = Fails(() => new LicenseVerifier(Options(Path.Combine(dir.Path, "x.jwt"), deviceFp: "")).Verify());
                Assert.Equal(LicenseErrorCodes.WrongDevice, e.Code);
            }
        }

        [Fact]
        public void AblaufToleranzIst300Sekunden()
        {
            // exp liegt in den Vektoren weit in der Zukunft oder weit in der Vergangenheit; die Toleranz
            // von 300 Sekunden prüft die Vergleichsfunktion direkt.
            long now = 1_800_000_000;
            Assert.False(LicenseVerifier.IsExpired(now - 300, now));
            Assert.True(LicenseVerifier.IsExpired(now - 301, now));
            Assert.False(LicenseVerifier.IsExpired(long.MaxValue, now));
        }

        [Fact]
        public void CheckLiefertDieExitCodesDesVertrags()
        {
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_DEV_MODE", null))
            {
                string cache = Path.Combine(dir.Path, "x.jwt");
                using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("valid")))
                {
                    var ok = CrelaLicense.Check(Options(cache));
                    Assert.Equal(0, ok.ExitCode);
                    Assert.True(ok.IsValid);
                    Assert.Equal("license-vector-1", ok.Claims.Sub);
                    Assert.Null(ok.Message);

                    var badMarker = Options(cache);
                    badMarker.MarkerToken = "NOT_A_MARKER";
                    var marker = CrelaLicense.Check(badMarker);
                    Assert.Equal(0xC2, marker.ExitCode);
                    Assert.Equal(LicenseErrorCodes.InvalidMarker, marker.Code);
                    Assert.Null(marker.Claims);

                    var emptyMarker = Options(cache);
                    emptyMarker.MarkerToken = "";
                    Assert.Equal(0xC2, CrelaLicense.Check(emptyMarker).ExitCode);

                    var badKey = Options(cache);
                    badKey.PubkeyHex = "00";
                    var key = CrelaLicense.Check(badKey);
                    Assert.Equal(0xC1, key.ExitCode);
                    Assert.Equal(LicenseErrorCodes.InvalidPubkey, key.Code);
                }

                using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", null))
                {
                    var none = CrelaLicense.Check(Options(cache));
                    Assert.Equal(0xC1, none.ExitCode);
                    Assert.Equal(LicenseErrorCodes.NotLaunchedFromCrela, none.Code);
                    Assert.Contains("Crela launcher", none.Message);
                }

                using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", Token("wrong_device")))
                    Assert.Equal(0xC1, CrelaLicense.Check(Options(cache)).ExitCode);
            }
        }

        [Fact]
        public void OhneCachePfadWirdDerStandardortGelesen()
        {
            // Nur unter Linux lässt sich der Datenordner umlenken (XDG_DATA_HOME), ohne den echten
            // Ordner des Rechners anzufassen; Windows und macOS deckt StandardCachePfadLiegtImLokalenDatenordner ab.
            if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Linux)) return;
            using (var dir = new TestSupport.TempDir())
            using (new TestSupport.EnvScope("CRELA_LICENSE_JWT", null))
            using (new TestSupport.EnvScope("XDG_DATA_HOME", dir.Path))
            {
                string cache = Platform.DefaultCachePath("vector-tool");
                Directory.CreateDirectory(Path.GetDirectoryName(cache));
                File.WriteAllText(cache, Token("valid") + "\n");
                Assert.Equal("license-vector-1", new LicenseVerifier(Options(null)).Verify().Sub);
            }
        }
    }
}
