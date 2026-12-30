package libseccomp

import (
	"fmt"

	sc "github.com/criyle/go-seccomp"
)

var native, nativeErr = sc.Native()

// ToSyscallName resolves a native syscall number for the ptrace handler.
func ToSyscallName(sysno uint) (string, error) {
	if nativeErr != nil {
		return "", nativeErr
	}
	nr := uint32(sysno)
	name, ok := native.Name(nr)
	if uint(nr) != sysno || !ok {
		return "", fmt.Errorf("syscall number does not exist: %d", sysno)
	}
	// Preserve the spelling used by existing arm64 handlers.
	if native == sc.ARM64 && name == "newfstatat" {
		return "fstatat", nil
	}
	return name, nil
}
