package crelalicense

import "os/exec"

// Fester Pfad statt Suche über PATH: Aus dem Finder gestartete Apps haben einen knappen PATH,
// und ein fremdes ioreg davor könnte eine beliebige ID liefern.
func machineID() (string, bool) {
	out, _ := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	return parseIOPlatformUUID(string(out))
}
