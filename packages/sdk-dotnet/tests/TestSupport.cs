using System;
using System.IO;
using System.Runtime.CompilerServices;
using Xunit;

// Die Tests setzen Umgebungsvariablen des Prozesses (CRELA_LICENSE_JWT, CRELA_DEV_MODE, ...);
// parallel laufende Tests würden sich gegenseitig stören.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Crela.License.Tests
{
    internal static class TestSupport
    {
        /// <summary>packages/sdk-dotnet, ermittelt aus dem Pfad dieser Quelldatei beim Kompilieren.</summary>
        internal static string PackageDir => Path.GetFullPath(Path.Combine(ThisDir(), ".."));

        internal static string LicenseVectorsPath => Path.GetFullPath(Path.Combine(PackageDir, "../../shared/license.vectors.json"));

        internal static string AgeSignalVectorsPath => Path.GetFullPath(Path.Combine(PackageDir, "../../shared/age-signal.vectors.json"));

        internal const string TestMarker = "CRELA_SDKv2_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        private static string ThisDir([CallerFilePath] string path = "") => Path.GetDirectoryName(path);

        /// <summary>Eigener Temp-Ordner je Test; Dispose löscht ihn wieder.</summary>
        internal sealed class TempDir : IDisposable
        {
            internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "crela-license-dotnet-" + Guid.NewGuid().ToString("N"));

            internal TempDir() => Directory.CreateDirectory(Path);

            public void Dispose() => Directory.Delete(Path, true);
        }

        /// <summary>Setzt Umgebungsvariablen für die Dauer eines Tests und stellt den alten Wert wieder her.</summary>
        internal sealed class EnvScope : IDisposable
        {
            private readonly string _name;
            private readonly string _before;

            internal EnvScope(string name, string value)
            {
                _name = name;
                _before = Environment.GetEnvironmentVariable(name);
                Environment.SetEnvironmentVariable(name, value);
            }

            public void Dispose() => Environment.SetEnvironmentVariable(_name, _before);
        }
    }
}
