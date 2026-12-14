package crelalicense

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Die Maschinen-ID muss byte-genau der Wert sein, den der Launcher (machine-uid 0.5) in fp schreibt.
// Gegengeprüft wird über einen unabhängigen Weg des Betriebssystems.
func TestDeviceFingerprintMatchesOperatingSystem(t *testing.T) {
	got := DeviceFingerprint()
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64").Output()
		if err != nil {
			t.Fatalf("reg query fehlgeschlagen: %v", err)
		}
		fields := strings.Fields(string(out))
		want := fields[len(fields)-1]
		if got != want {
			t.Fatalf("DeviceFingerprint %q, Registry %q", got, want)
		}
	case "linux":
		want := ""
		for _, p := range []string{"/var/lib/dbus/machine-id", "/etc/machine-id"} {
			if raw, err := os.ReadFile(p); err == nil {
				want = strings.TrimSpace(string(raw))
				break
			}
		}
		if got != want {
			t.Fatalf("DeviceFingerprint %q, machine-id %q", got, want)
		}
	case "darwin":
		if !regexp.MustCompile(`^[0-9A-Fa-f-]{36}$`).MatchString(got) {
			t.Fatalf("IOPlatformUUID nicht gelesen: %q", got)
		}
	default:
		if got != "" {
			t.Fatalf("unbekanntes System, erwartet leer: %q", got)
		}
	}
}

func TestFirstMachineIDFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "fehlt")
	first := filepath.Join(dir, "dbus")
	second := filepath.Join(dir, "etc")
	empty := filepath.Join(dir, "leer")
	os.WriteFile(first, []byte("  0123456789abcdef0123456789abcdef\n"), 0o600)
	os.WriteFile(second, []byte("fedcba9876543210fedcba9876543210\n"), 0o600)
	os.WriteFile(empty, []byte("\n"), 0o600)

	cases := []struct {
		name  string
		paths []string
		want  string
		ok    bool
	}{
		{"erste Datei gewinnt", []string{first, second}, "0123456789abcdef0123456789abcdef", true},
		{"zweite, wenn die erste fehlt", []string{missing, second}, "fedcba9876543210fedcba9876543210", true},
		// Wie machine-uid: eine lesbare, aber leere erste Datei gilt, die zweite wird nicht gelesen.
		{"leere erste Datei", []string{empty, second}, "", true},
		{"keine Datei", []string{missing, missing}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := firstMachineIDFile(c.paths...)
			if got != c.want || ok != c.ok {
				t.Fatalf("(%q, %v), erwartet (%q, %v)", got, ok, c.want, c.ok)
			}
		})
	}
}

func TestParseIOPlatformUUID(t *testing.T) {
	out := "+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000234, registered>\n" +
		"    {\n" +
		"      \"IOPlatformSerialNumber\" = \"C02XXXXXXX\"\n" +
		"      \"IOPlatformUUID\" = \"6F1E2D3C-4B5A-4968-8776-A5B4C3D2E1F0\"\n" +
		"    }\n"
	if got, ok := parseIOPlatformUUID(out); !ok || got != "6F1E2D3C-4B5A-4968-8776-A5B4C3D2E1F0" {
		t.Fatalf("(%q, %v)", got, ok)
	}
	if _, ok := parseIOPlatformUUID("+-o Root\n"); ok {
		t.Fatal("ohne IOPlatformUUID darf nichts gefunden werden")
	}
}
