using System;
using System.Collections.Generic;

namespace Crela.License
{
    /// <summary>Outcome of <see cref="CrelaLicense.Check(LicenseVerifierOptions)"/>: what VerifyOrExit would do, without exiting.</summary>
    public sealed class LicenseCheckResult
    {
        /// <summary>0 when the licence is valid, otherwise 0xC1 (licence) or 0xC2 (marker).</summary>
        public int ExitCode { get; internal set; }
        /// <summary>One of <see cref="LicenseErrorCodes"/>, or null when valid.</summary>
        public string Code { get; internal set; }
        /// <summary>Reason in English, or null when valid.</summary>
        public string Message { get; internal set; }
        /// <summary>The verified claims, or null on failure.</summary>
        public LicenseClaims Claims { get; internal set; }
        /// <summary>True when the licence is valid.</summary>
        public bool IsValid => ExitCode == 0;
    }

    /// <summary>
    /// Crela License SDK for .NET and Unity. Reads the JWT the Crela launcher hands to your tool
    /// (CRELA_LICENSE_JWT, else the cache file) and verifies it offline against a compiled-in
    /// Ed25519 public key. No network call happens.
    /// </summary>
    public static class CrelaLicense
    {
        /// <summary>SDK version, same as the Node and Rust SDK.</summary>
        public const string Version = "1.2.0";

        /// <summary>Prefix of every v2 marker token.</summary>
        public const string MarkerPrefix = "CRELA_SDKv2_";

        /// <summary>Ed25519 public key of crela.io (32 bytes hex), the default for every check.</summary>
        public const string ProductionPubkeyHex = "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231";

        /// <summary>Exit code when the licence check fails.</summary>
        public const int ExitCodeLicense = 0xC1;

        /// <summary>Exit code when the marker token is missing or malformed.</summary>
        public const int ExitCodeMarker = 0xC2;

        /// <summary>Age brackets of California's Digital Age Assurance Act (Civ. Code § 1798.501 (a)(2)), youngest first.</summary>
        public static readonly IReadOnlyList<string> AgeBrackets = new[] { "under-13", "13-15", "16-17", "18-plus" };

        /// <summary>
        /// Verifies the licence and returns its claims. On failure it writes the reason to stderr
        /// and exits the process with 0xC1, or with 0xC2 when the marker is missing or malformed.
        /// Pass the marker from the developer dashboard as a string literal.
        /// </summary>
        public static LicenseClaims VerifyOrExit(string toolSlug, string markerToken) =>
            VerifyOrExit(new LicenseVerifierOptions { ToolSlug = toolSlug, MarkerToken = markerToken });

        /// <summary>Like <see cref="VerifyOrExit(string, string)"/>, with all options.</summary>
        public static LicenseClaims VerifyOrExit(LicenseVerifierOptions options)
        {
            LicenseCheckResult result = Check(options);
            if (!result.IsValid) Exit(result.ExitCode, result.Message);
            return result.Claims;
        }

        /// <summary>
        /// Runs the same check as VerifyOrExit but returns the outcome instead of exiting, for hosts
        /// that must shut down on their own terms (Unity: Application.Quit).
        /// </summary>
        public static LicenseCheckResult Check(LicenseVerifierOptions options)
        {
            if (options == null) throw new ArgumentNullException(nameof(options));
            string markerProblem = MarkerProblem(options.MarkerToken);
            if (markerProblem != null)
                return new LicenseCheckResult { ExitCode = ExitCodeMarker, Code = LicenseErrorCodes.InvalidMarker, Message = markerProblem };
            try
            {
                return new LicenseCheckResult { Claims = new LicenseVerifier(options).Verify() };
            }
            catch (LicenseException e)
            {
                return new LicenseCheckResult { ExitCode = ExitCodeLicense, Code = e.Code, Message = e.Message };
            }
        }

        /// <summary>
        /// The device id the licence is bound to (the fp claim): MachineGuid on Windows,
        /// IOPlatformUUID on macOS, machine-id on Linux. Empty when it cannot be read; the licence
        /// check then fails.
        /// </summary>
        public static string DeviceFingerprint() => MachineId.Get() ?? "";

        /// <summary>
        /// Age signal from the Crela launcher (California Digital Age Assurance Act, in force from
        /// January 1, 2027): the age bracket of the device's primary user, read from
        /// CRELA_AGE_SIGNAL. Call it when your tool starts. Null means there is no signal: the
        /// operating system gave none, or the tool was not started by the launcher.
        /// </summary>
        public static string AgeSignal()
        {
            string value = Environment.GetEnvironmentVariable("CRELA_AGE_SIGNAL");
            foreach (string bracket in AgeBrackets)
                if (bracket == value) return bracket;
            return null;
        }

        /// <summary>Grund, warum der Marker unbrauchbar ist, oder null.</summary>
        internal static string MarkerProblem(string marker)
        {
            if (string.IsNullOrEmpty(marker))
                return "marker token is empty. Fetch the marker from the developer dashboard and pass it as a string literal - without it the review rejects the upload (KO-10).";
            if (!marker.StartsWith(MarkerPrefix, StringComparison.Ordinal))
                return "invalid marker token (must start with " + MarkerPrefix + ")";
            return null;
        }

        internal static void Exit(int exitCode, string message)
        {
            Console.Error.WriteLine("crela-license: " + message);
            Environment.Exit(exitCode);
        }
    }
}
