using System;
using System.IO;
using System.Runtime.InteropServices;

namespace Crela.License
{
    /// <summary>Lokaler Datenordner wie data_local_dir des Rust-Crates directories, das der Launcher nutzt.</summary>
    internal static class Platform
    {
        /// <summary>&lt;DATA_LOCAL&gt;/crela/licenses/&lt;slug&gt;.jwt (Lizenzvertrag Punkt 1).</summary>
        internal static string DefaultCachePath(string toolSlug) =>
            Path.Combine(DataLocalDir(), "crela", "licenses", toolSlug + ".jwt");

        private static string DataLocalDir()
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                return Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                return Path.Combine(Home(), "Library", "Application Support");
            // Linux: XDG_DATA_HOME nur als absoluter Pfad, sonst ~/.local/share (XDG Base Directory).
            string xdg = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
            if (!string.IsNullOrEmpty(xdg) && Path.IsPathRooted(xdg)) return xdg;
            return Path.Combine(Home(), ".local", "share");
        }

        private static string Home()
        {
            string home = Environment.GetEnvironmentVariable("HOME");
            return string.IsNullOrEmpty(home) ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : home;
        }
    }
}
