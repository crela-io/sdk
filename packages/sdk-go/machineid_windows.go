package crelalicense

import (
	"strings"
	"syscall"
	"unsafe"
)

// machineID liest MachineGuid aus HKLM\SOFTWARE\Microsoft\Cryptography, immer aus der
// 64-Bit-Ansicht der Registry, wie machine-uid 0.5 auch in einem 32-Bit-Prozess. Nur die
// Standardbibliothek: syscall statt golang.org/x/sys.
func machineID() (string, bool) {
	subkey, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, subkey, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &key) != nil {
		return "", false
	}
	defer syscall.RegCloseKey(key)

	name, _ := syscall.UTF16PtrFromString("MachineGuid")
	var typ, size uint32
	if syscall.RegQueryValueEx(key, name, nil, &typ, nil, &size) != nil || size < 2 {
		return "", false
	}
	if typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	if syscall.RegQueryValueEx(key, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return "", false
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf)), true
}
