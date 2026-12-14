using UnityEngine;

namespace Crela.License
{
    /// <summary>
    /// Tool slug and marker for <see cref="CrelaLicenseBootstrap"/>. Create it with
    /// Assets &gt; Create &gt; Crela &gt; License Settings and keep it at
    /// Assets/Resources/CrelaLicenseSettings.asset.
    /// </summary>
    [CreateAssetMenu(menuName = "Crela/License Settings", fileName = ResourceName)]
    public sealed class CrelaLicenseSettings : ScriptableObject
    {
        /// <summary>Name under Resources/ that the bootstrap loads.</summary>
        public const string ResourceName = "CrelaLicenseSettings";

        /// <summary>Tool slug on Crela.</summary>
        public string toolSlug;

        /// <summary>Marker token from the developer dashboard (CRELA_SDKv2_...).</summary>
        public string markerToken;
    }
}
