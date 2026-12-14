using System;
using System.Linq;
using System.Reflection;
using Crela.License;

namespace Crela.License.Sample
{
    internal static class Program
    {
        // Der Marker steht als String-Literal im eigenen Assembly; dort sucht ihn die Prüfung (KO-10).
#if CRELA_BAD_MARKER
        private const string Marker = "NOT_A_CRELA_MARKER";
#else
        private const string Marker = "CRELA_SDKv2_c2FtcGxlLW1hcmtlci1mb3ItdGhlLWRvdG5ldC1zZGs";
#endif

        private static int Main()
        {
            var metadata = typeof(Program).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
                .ToDictionary(a => a.Key, a => a.Value);
            string slug = metadata["CrelaToolSlug"]!;
            string? pubkey = string.IsNullOrEmpty(metadata["CrelaPubkeyHex"]) ? null : metadata["CrelaPubkeyHex"];

            LicenseClaims claims = CrelaLicense.VerifyOrExit(new LicenseVerifierOptions
            {
                ToolSlug = slug,
                MarkerToken = Marker,
                PubkeyHex = pubkey,
            });

            Console.WriteLine($"Licence valid: {claims.Sub} for {claims.Tool}, expires {DateTimeOffset.FromUnixTimeSeconds(claims.Exp):yyyy-MM-dd}");
            Console.WriteLine($"Age signal: {CrelaLicense.AgeSignal() ?? "none"}");
            return 0;
        }
    }
}
