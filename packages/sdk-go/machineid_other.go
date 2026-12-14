//go:build !windows && !linux && !darwin

package crelalicense

// Der Launcher läuft nur unter Windows, macOS und Linux; anderswo gibt es keine Lizenz.
func machineID() (string, bool) {
	return "", false
}
