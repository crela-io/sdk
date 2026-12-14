using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Crela.License
{
    /// <summary>
    /// Maschinen-ID wie das Rust-Crate machine-uid 0.5, das der Launcher in den fp-Claim schreibt
    /// (Lizenzvertrag Punkt 6): Windows MachineGuid, Linux /var/lib/dbus/machine-id oder
    /// /etc/machine-id, macOS IOPlatformUUID.
    /// </summary>
    internal static class MachineId
    {
        private const uint RrfRtRegSz = 0x00000002;
        private const uint RrfSubkeyWow6464Key = 0x00010000;
        private static readonly char[] QuoteOrWhitespace = { '"', ' ', '\t', '\r', '\n', '\v', '\f' };
        private static readonly IntPtr HkeyLocalMachine = new IntPtr(unchecked((int)0x80000002));

        // RegGetValueW statt Microsoft.Win32.Registry: netstandard2.0 hat Registry nicht ohne
        // NuGet-Paket, und unter IL2CPP fehlt es ganz. RRF_SUBKEY_WOW6464KEY liest die 64-Bit-Ansicht
        // auch aus einem 32-Bit-Prozess, wie machine-uid mit KEY_WOW64_64KEY.
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegGetValueW(IntPtr hkey, string subKey, string value, uint flags, IntPtr type, byte[] data, ref uint dataSize);

        /// <summary>Die Maschinen-ID oder null, wenn sie sich nicht lesen lässt.</summary>
        internal static string Get()
        {
            try
            {
                string id;
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) id = ReadWindows();
                else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) id = ParseIoregPlatformUuid(RunIoreg());
                else id = ReadFirstFile("/var/lib/dbus/machine-id", "/etc/machine-id");
                return string.IsNullOrEmpty(id) ? null : id;
            }
            catch (Exception)
            {
                // Nicht lesbar heißt WRONG_DEVICE in der Prüfung (fail-closed), kein Absturz.
                return null;
            }
        }

        private static string ReadWindows()
        {
            const string subKey = @"SOFTWARE\Microsoft\Cryptography";
            uint size = 0;
            if (RegGetValueW(HkeyLocalMachine, subKey, "MachineGuid", RrfRtRegSz | RrfSubkeyWow6464Key, IntPtr.Zero, null, ref size) != 0 || size == 0) return null;
            var data = new byte[size];
            if (RegGetValueW(HkeyLocalMachine, subKey, "MachineGuid", RrfRtRegSz | RrfSubkeyWow6464Key, IntPtr.Zero, data, ref size) != 0) return null;
            return Encoding.Unicode.GetString(data, 0, (int)size).TrimEnd('\0').Trim();
        }

        /// <summary>Linux: erste lesbare Datei, Leerraum am Rand entfernt; null, wenn keine lesbar ist.</summary>
        internal static string ReadFirstFile(string primary, string fallback)
        {
            foreach (string path in new[] { primary, fallback })
            {
                try
                {
                    return File.ReadAllText(path).Trim();
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
            return null;
        }

        private static string RunIoreg()
        {
            var psi = new ProcessStartInfo("ioreg", "-rd1 -c IOPlatformExpertDevice")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using (var process = Process.Start(psi))
            {
                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();
                return output;
            }
        }

        /// <summary>Wert der ersten Zeile mit IOPlatformUUID, wie machine-uid extract_id; null ohne Treffer.</summary>
        internal static string ParseIoregPlatformUuid(string output)
        {
            foreach (string line in output.Split('\n'))
            {
                if (!line.Contains("IOPlatformUUID")) continue;
                string value = line.Substring(line.LastIndexOf('=') + 1);
                return value.Trim(QuoteOrWhitespace);
            }
            return null;
        }
    }
}
