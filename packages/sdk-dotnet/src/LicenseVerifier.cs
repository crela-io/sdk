using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Crela.License
{
    /// <summary>Error codes of <see cref="LicenseException"/>, identical in every Crela SDK.</summary>
    public static class LicenseErrorCodes
    {
        /// <summary>No token in CRELA_LICENSE_JWT and no cache file.</summary>
        public const string NotLaunchedFromCrela = "NOT_LAUNCHED_FROM_CRELA";
        /// <summary>Not three base64url parts, signature not 64 bytes, or payload not a JSON object.</summary>
        public const string InvalidJwtFormat = "INVALID_JWT_FORMAT";
        /// <summary>The Ed25519 signature does not verify (or is non-canonical).</summary>
        public const string InvalidSignature = "INVALID_SIGNATURE";
        /// <summary>exp plus 300 seconds of clock skew lies in the past.</summary>
        public const string Expired = "EXPIRED";
        /// <summary>The licence was issued for a different tool slug.</summary>
        public const string WrongTool = "WRONG_TOOL";
        /// <summary>The licence is bound to a different machine, or the machine id cannot be read.</summary>
        public const string WrongDevice = "WRONG_DEVICE";
        /// <summary>sub, tool, fp or exp missing or of the wrong type (also: empty tool slug).</summary>
        public const string MissingClaim = "MISSING_CLAIM";
        /// <summary>The public key is not 64 hex characters or not a point on the curve.</summary>
        public const string InvalidPubkey = "INVALID_PUBKEY";
        /// <summary>The marker token does not start with CRELA_SDKv2_.</summary>
        public const string InvalidMarker = "INVALID_MARKER";
    }

    /// <summary>Licence check failed; <see cref="Code"/> is one of <see cref="LicenseErrorCodes"/>.</summary>
    public sealed class LicenseException : Exception
    {
        /// <summary>Machine-readable reason, one of <see cref="LicenseErrorCodes"/>.</summary>
        public string Code { get; }

        internal LicenseException(string code, string message) : base(message)
        {
            Code = code;
        }
    }

    /// <summary>Verified licence claims.</summary>
    public sealed class LicenseClaims
    {
        /// <summary>Licence id.</summary>
        public string Sub { get; internal set; }
        /// <summary>Tool slug.</summary>
        public string Tool { get; internal set; }
        /// <summary>Device fingerprint (machine id) the licence is bound to.</summary>
        public string Fp { get; internal set; }
        /// <summary>Unix timestamp, issued at (0 if absent).</summary>
        public long Iat { get; internal set; }
        /// <summary>Unix timestamp, expires at.</summary>
        public long Exp { get; internal set; }
        /// <summary>Grace period in seconds (0 if absent).</summary>
        public long Grace { get; internal set; }
        /// <summary>True when dev mode skipped the verification.</summary>
        public bool IsDev { get; internal set; }
    }

    /// <summary>Options for <see cref="LicenseVerifier"/>.</summary>
    public sealed class LicenseVerifierOptions
    {
        /// <summary>Tool slug; must match the tool claim of the licence.</summary>
        public string ToolSlug { get; set; }
        /// <summary>Marker token from the developer dashboard (CRELA_SDKv2_...). Pass it as a string literal so it ends up in your assembly.</summary>
        public string MarkerToken { get; set; }
        /// <summary>Ed25519 public key, 64 hex characters. Defaults to the crela.io production key.</summary>
        public string PubkeyHex { get; set; }
        /// <summary>Override the cache file (default: &lt;DATA_LOCAL&gt;/crela/licenses/&lt;slug&gt;.jwt).</summary>
        public string CachePath { get; set; }
        /// <summary>Honour CRELA_DEV_MODE=1 (skip verification). Default false; never enable it in a shipped build.</summary>
        public bool AllowDevMode { get; set; }
        /// <summary>Override the local device fingerprint (tests only). Default: the machine id.</summary>
        public string DeviceFp { get; set; }
    }

    /// <summary>Offline verification of the licence token the Crela launcher hands to your tool.</summary>
    public sealed class LicenseVerifier
    {
        private const long SkewSeconds = 300; // 5 Minuten Toleranz für abweichende Uhren

        private readonly string _toolSlug;
        private readonly byte[] _pubkey;
        private readonly string _cachePath;
        private readonly bool _allowDevMode;
        private readonly string _deviceFp;

        /// <summary>Throws <see cref="LicenseException"/> for an invalid marker, slug or public key.</summary>
        public LicenseVerifier(LicenseVerifierOptions options)
        {
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (string.IsNullOrEmpty(options.ToolSlug)) throw new LicenseException(LicenseErrorCodes.MissingClaim, "toolSlug is required");
            string markerProblem = CrelaLicense.MarkerProblem(options.MarkerToken);
            if (markerProblem != null) throw new LicenseException(LicenseErrorCodes.InvalidMarker, markerProblem);
            _pubkey = DecodePubkey(options.PubkeyHex ?? CrelaLicense.ProductionPubkeyHex);
            _toolSlug = options.ToolSlug;
            _cachePath = options.CachePath;
            _allowDevMode = options.AllowDevMode;
            _deviceFp = options.DeviceFp;
        }

        /// <summary>Verifies the licence; throws <see cref="LicenseException"/> on failure.</summary>
        public LicenseClaims Verify()
        {
            if (_allowDevMode && Environment.GetEnvironmentVariable("CRELA_DEV_MODE") == "1") return DevClaims();

            LicenseClaims claims = VerifyJwt(ResolveToken());

            if (claims.Tool != _toolSlug)
                throw new LicenseException(LicenseErrorCodes.WrongTool, "Licence was issued for a different tool (expected: " + _toolSlug + ", found: " + claims.Tool + ")");

            if (IsExpired(claims.Exp, DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
                throw new LicenseException(LicenseErrorCodes.Expired, "Licence has expired");

            // Gerätebindung: sonst ließe sich ein gültiges Token auf beliebig viele Rechner kopieren.
            // Fail-closed, wenn die Maschinen-ID nicht lesbar ist.
            string localFp = _deviceFp ?? MachineId.Get();
            if (string.IsNullOrEmpty(localFp) || localFp.ToLowerInvariant() != claims.Fp.ToLowerInvariant())
                throw new LicenseException(LicenseErrorCodes.WrongDevice, "Licence is bound to a different device (it was copied from another machine)");

            return claims;
        }

        /// <summary>Verifies the licence; on failure writes the reason to stderr and exits with 0xC1.</summary>
        public LicenseClaims VerifyOrExit()
        {
            try
            {
                return Verify();
            }
            catch (LicenseException e)
            {
                CrelaLicense.Exit(CrelaLicense.ExitCodeLicense, e.Message);
                return null;
            }
        }

        /// <summary>exp + 300 &lt; now, ohne Überlauf bei sehr großem exp.</summary>
        internal static bool IsExpired(long exp, long now) => exp < now - SkewSeconds;

        private static byte[] DecodePubkey(string hex)
        {
            var bytes = new byte[32];
            bool ok = hex.Length == 64;
            for (int i = 0; ok && i < 32; i++)
            {
                int hi = HexValue(hex[2 * i]), lo = HexValue(hex[2 * i + 1]);
                ok = hi >= 0 && lo >= 0;
                bytes[i] = (byte)((hi << 4) | lo);
            }
            if (!ok || !Ed25519.IsValidPublicKey(bytes))
                throw new LicenseException(LicenseErrorCodes.InvalidPubkey, "Ed25519 public key is missing or malformed");
            return bytes;
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        private string ResolveToken()
        {
            string env = Environment.GetEnvironmentVariable("CRELA_LICENSE_JWT");
            if (!string.IsNullOrEmpty(env)) return env;

            string cached = ReadCacheFile(_cachePath ?? Platform.DefaultCachePath(_toolSlug));
            if (cached != null) return cached;

            throw new LicenseException(LicenseErrorCodes.NotLaunchedFromCrela,
                "No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.");
        }

        private static string ReadCacheFile(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                string raw = File.ReadAllText(path, Encoding.UTF8).Trim();
                return raw.Length > 0 ? raw : null;
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
        }

        private LicenseClaims DevClaims()
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return new LicenseClaims { Sub = "dev-mode", Tool = _toolSlug, Fp = "dev-fingerprint", Iat = now, Exp = now + 86400, Grace = 86400, IsDev = true };
        }

        private LicenseClaims VerifyJwt(string token)
        {
            string[] parts = token.Split('.');
            if (parts.Length != 3) throw Malformed("Malformed licence token");

            byte[] payloadBytes, signature;
            try
            {
                payloadBytes = Base64Url.Decode(parts[1]);
                signature = Base64Url.Decode(parts[2]);
            }
            catch (FormatException)
            {
                throw Malformed("Licence token is not valid base64url");
            }
            if (signature.Length != 64) throw Malformed("Licence signature has wrong length: " + signature.Length);

            byte[] signingInput = Encoding.UTF8.GetBytes(parts[0] + "." + parts[1]);
            if (!Ed25519.Verify(_pubkey, signingInput, signature))
                throw new LicenseException(LicenseErrorCodes.InvalidSignature, "Licence signature could not be verified");

            Dictionary<string, object> raw;
            try
            {
                raw = Json.Parse(new UTF8Encoding(false, true).GetString(payloadBytes)) as Dictionary<string, object>;
            }
            catch (Exception e) when (e is FormatException || e is ArgumentException)
            {
                throw Malformed("Licence payload is not valid JSON");
            }
            if (raw == null) throw Malformed("Licence payload is not a JSON object");

            long exp;
            if (!Json.TryNonNegativeInteger(Get(raw, "exp"), out exp))
                throw new LicenseException(LicenseErrorCodes.MissingClaim, "Incomplete licence claims: exp");
            long iat, grace;
            Json.TryNonNegativeInteger(Get(raw, "iat"), out iat);
            Json.TryNonNegativeInteger(Get(raw, "grace"), out grace);
            return new LicenseClaims
            {
                Sub = RequireString(raw, "sub"),
                Tool = RequireString(raw, "tool"),
                Fp = RequireString(raw, "fp"),
                Iat = iat,
                Exp = exp,
                Grace = grace,
            };
        }

        private static LicenseException Malformed(string message) => new LicenseException(LicenseErrorCodes.InvalidJwtFormat, message);

        private static object Get(Dictionary<string, object> raw, string key)
        {
            object value;
            return raw.TryGetValue(key, out value) ? value : null;
        }

        private static string RequireString(Dictionary<string, object> raw, string key)
        {
            var value = Get(raw, key) as string;
            if (string.IsNullOrEmpty(value)) throw new LicenseException(LicenseErrorCodes.MissingClaim, "Incomplete licence claims: " + key);
            return value;
        }
    }
}
