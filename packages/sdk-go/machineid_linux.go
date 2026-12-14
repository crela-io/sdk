package crelalicense

func machineID() (string, bool) {
	return firstMachineIDFile("/var/lib/dbus/machine-id", "/etc/machine-id")
}
