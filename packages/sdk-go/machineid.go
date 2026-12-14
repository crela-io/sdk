package crelalicense

import (
	"os"
	"strings"
)

// DeviceFingerprint returns the device id the licence is bound to (the fp claim): MachineGuid on
// Windows, IOPlatformUUID on macOS, machine-id on Linux. Empty when the id cannot be read; the
// licence check then fails.
func DeviceFingerprint() string {
	id, _ := machineID()
	return id
}

// firstMachineIDFile liest wie machine-uid 0.5 unter Linux: Ist die erste Datei lesbar, gilt ihr
// Inhalt ohne Leerraum am Rand, auch wenn er leer ist; sonst die nächste.
func firstMachineIDFile(paths ...string) (string, bool) {
	for _, p := range paths {
		if raw, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(raw)), true
		}
	}
	return "", false
}

// parseIOPlatformUUID nimmt wie machine-uid 0.5 unter macOS die erste Zeile mit IOPlatformUUID,
// den Teil nach dem letzten "=" ohne Anführungszeichen und Leerraum.
func parseIOPlatformUUID(ioregOutput string) (string, bool) {
	for _, line := range strings.Split(ioregOutput, "\n") {
		if strings.Contains(line, "IOPlatformUUID") {
			value := line[strings.LastIndex(line, "=")+1:]
			return strings.Trim(value, "\" \t\r\n"), true
		}
	}
	return "", false
}
