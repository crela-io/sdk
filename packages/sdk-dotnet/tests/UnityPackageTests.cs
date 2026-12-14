using System.IO;
using System.Linq;
using System.Text.Json;
using System.Xml.Linq;
using Xunit;

namespace Crela.License.Tests
{
    /// <summary>
    /// Das Unity-Paket (unity/) trägt Kopien der Quelldateien aus src/, weil ein UPM-Paket aus einer
    /// Git-URL nur Dateien innerhalb seines Ordners sieht. Dieser Test hält beide gleich.
    /// </summary>
    public class UnityPackageTests
    {
        private static string Src => Path.Combine(TestSupport.PackageDir, "src");
        private static string Runtime => Path.Combine(TestSupport.PackageDir, "unity", "Runtime");

        private static string Normalized(string path) => File.ReadAllText(path).Replace("\r\n", "\n");

        [Fact]
        public void RuntimeEnthältJedeQuelldateiUnverändert()
        {
            var sources = Directory.GetFiles(Src, "*.cs").Select(Path.GetFileName).ToList();
            Assert.NotEmpty(sources);
            foreach (string name in sources)
            {
                string copy = Path.Combine(Runtime, name);
                Assert.True(File.Exists(copy), $"unity/Runtime/{name} fehlt: cp src/{name} unity/Runtime/");
                Assert.True(Normalized(Path.Combine(Src, name)) == Normalized(copy), $"unity/Runtime/{name} weicht ab: cp src/{name} unity/Runtime/");
            }
        }

        [Fact]
        public void RuntimeHatKeineVerwaistenKopien()
        {
            var sources = Directory.GetFiles(Src, "*.cs").Select(Path.GetFileName).ToHashSet();
            var unityOnly = new[] { "CrelaLicenseBootstrap.cs", "CrelaLicenseSettings.cs" };
            foreach (string name in Directory.GetFiles(Runtime, "*.cs").Select(Path.GetFileName))
                Assert.True(sources.Contains(name) || unityOnly.Contains(name), $"unity/Runtime/{name} hat kein Gegenstück in src/");
        }

        [Fact]
        public void JedeDateiImPaketHatEineMetaDatei()
        {
            // Unity ignoriert in unveränderlichen Paketen (Git-URL) jede Datei ohne .meta.
            string root = Path.Combine(TestSupport.PackageDir, "unity");
            foreach (string entry in Directory.GetFileSystemEntries(root, "*", SearchOption.AllDirectories).Where(e => !e.EndsWith(".meta")))
                Assert.True(File.Exists(entry + ".meta"), $"{entry}.meta fehlt");
            var guids = Directory.GetFiles(root, "*.meta", SearchOption.AllDirectories)
                .Select(f => File.ReadAllLines(f).Single(l => l.StartsWith("guid: ")))
                .ToList();
            Assert.Equal(guids.Count, guids.Distinct().Count());
        }

        [Fact]
        public void VersionenStimmenÜberein()
        {
            string csproj = XDocument.Load(Path.Combine(Src, "Crela.License.csproj")).Descendants("Version").Single().Value;
            string unity = JsonDocument.Parse(File.ReadAllText(Path.Combine(TestSupport.PackageDir, "unity", "package.json"))).RootElement.GetProperty("version").GetString();
            Assert.Equal(csproj, unity);
            Assert.Equal(CrelaLicense.Version, csproj);
        }
    }
}
