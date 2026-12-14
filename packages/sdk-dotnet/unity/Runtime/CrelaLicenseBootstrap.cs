using UnityEngine;

namespace Crela.License
{
    /// <summary>
    /// Unity entry point. Checks the licence before the first scene loads, either from
    /// Resources/CrelaLicenseSettings or through your own call to <see cref="VerifyOrQuit"/>.
    /// On failure the player quits through Application.Quit with 0xC1 (licence) or 0xC2 (marker),
    /// the same exit codes as CrelaLicense.VerifyOrExit; Environment.Exit is not used because it
    /// bypasses Unity's shutdown. In the Editor the failure is only logged.
    /// </summary>
    public static class CrelaLicenseBootstrap
    {
        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        private static void RunFromSettings()
        {
            // Ohne Settings-Asset prüft der Developer selbst über VerifyOrQuit (Marker als Konstante).
            var settings = Resources.Load<CrelaLicenseSettings>(CrelaLicenseSettings.ResourceName);
            if (settings != null) VerifyOrQuit(settings.toolSlug, settings.markerToken);
        }

        /// <summary>
        /// Verifies the licence and returns its claims; on failure logs the reason, quits the
        /// player and returns null. Pass the marker as a string literal.
        /// </summary>
        public static LicenseClaims VerifyOrQuit(string toolSlug, string markerToken)
        {
            LicenseCheckResult result = CrelaLicense.Check(new LicenseVerifierOptions { ToolSlug = toolSlug, MarkerToken = markerToken });
            if (result.IsValid) return result.Claims;
            Debug.LogError("crela-license: " + result.Message);
            if (!Application.isEditor) Application.Quit(result.ExitCode);
            return null;
        }
    }
}
