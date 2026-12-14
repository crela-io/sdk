using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Xunit;

namespace Crela.License.Tests
{
    public class MachineIdTests
    {
        [Fact]
        public void DeviceFingerprintIstDieMaschinenIdDesBetriebssystems()
        {
            string expected;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                // Unabhängige Quelle: reg.exe, ausdrücklich in der 64-Bit-Ansicht der Registry.
                var psi = new ProcessStartInfo("reg", @"query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid /reg:64")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit();
                    expected = output.Split('\n').Single(l => l.Contains("MachineGuid")).Trim().Split(' ').Last();
                }
                Assert.Matches("^[0-9a-fA-F-]{36}$", expected);
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                expected = File.Exists("/var/lib/dbus/machine-id") ? File.ReadAllText("/var/lib/dbus/machine-id").Trim()
                    : File.Exists("/etc/machine-id") ? File.ReadAllText("/etc/machine-id").Trim()
                    : "";
            }
            else
            {
                var psi = new ProcessStartInfo("ioreg", "-rd1 -c IOPlatformExpertDevice") { RedirectStandardOutput = true, UseShellExecute = false };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit();
                    expected = output.Split('\n').First(l => l.Contains("IOPlatformUUID")).Split('=').Last().Trim().Trim('"');
                }
            }

            Assert.Equal(expected, CrelaLicense.DeviceFingerprint());
        }

        [Fact]
        public void LiestIOPlatformUUIDAusDerIoregAusgabe()
        {
            const string output = "+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000253, registered, matched, active, busy 0 (35 ms), retain 39>\n" +
                "  {\n" +
                "    \"IOPlatformSerialNumber\" = \"XYZ123\"\n" +
                "    \"IOPlatformUUID\" = \"8E7B3C11-2F4A-5D6E-9A8B-1C2D3E4F5A6B\"\n" +
                "    \"IOBusyInterest\" = \"IOCommand is not serializable\"\n" +
                "  }\n";
            Assert.Equal("8E7B3C11-2F4A-5D6E-9A8B-1C2D3E4F5A6B", MachineId.ParseIoregPlatformUuid(output));
            Assert.Null(MachineId.ParseIoregPlatformUuid("+-o Root\n  {\n  }\n"));
        }

        [Fact]
        public void LinuxNimmtDbusVorEtcUndEntferntLeerraum()
        {
            using (var dir = new TestSupport.TempDir())
            {
                string dbus = Path.Combine(dir.Path, "dbus-machine-id");
                string etc = Path.Combine(dir.Path, "etc-machine-id");
                File.WriteAllText(etc, "etc0123456789abcdef0123456789ab\n");
                Assert.Equal("etc0123456789abcdef0123456789ab", MachineId.ReadFirstFile(dbus, etc));
                File.WriteAllText(dbus, "  dbus123456789abcdef0123456789a\n");
                Assert.Equal("dbus123456789abcdef0123456789a", MachineId.ReadFirstFile(dbus, etc));
                Assert.Null(MachineId.ReadFirstFile(Path.Combine(dir.Path, "a"), Path.Combine(dir.Path, "b")));
            }
        }

        [Fact]
        public void StandardCachePfadLiegtImLokalenDatenordner()
        {
            string expectedBase;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                expectedBase = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                expectedBase = Path.Combine(Environment.GetEnvironmentVariable("HOME"), "Library", "Application Support");
            else
                expectedBase = null;

            if (expectedBase != null)
            {
                Assert.Equal(Path.Combine(expectedBase, "crela", "licenses", "my-tool.jwt"), Platform.DefaultCachePath("my-tool"));
                return;
            }

            using (new TestSupport.EnvScope("XDG_DATA_HOME", "/srv/xdg"))
                Assert.Equal("/srv/xdg/crela/licenses/my-tool.jwt", Platform.DefaultCachePath("my-tool"));
            using (new TestSupport.EnvScope("XDG_DATA_HOME", "relativ/pfad"))
                Assert.Equal(Path.Combine(Environment.GetEnvironmentVariable("HOME"), ".local/share/crela/licenses/my-tool.jwt"), Platform.DefaultCachePath("my-tool"));
            using (new TestSupport.EnvScope("XDG_DATA_HOME", null))
                Assert.Equal(Path.Combine(Environment.GetEnvironmentVariable("HOME"), ".local/share/crela/licenses/my-tool.jwt"), Platform.DefaultCachePath("my-tool"));
        }
    }
}
