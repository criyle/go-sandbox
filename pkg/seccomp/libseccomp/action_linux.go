package libseccomp

import (
	"syscall"

	sc "github.com/criyle/go-seccomp"
)

// ToSeccompAction translates a builder action into a go-seccomp action.
// The builder's plain errno action returns EPERM.
func ToSeccompAction(a Action) sc.Action {
	switch a.Action() {
	case ActionAllow:
		return sc.Allow()
	case ActionErrno:
		return sc.Errno(syscall.EPERM)
	case ActionTrace:
		return sc.Trace(0)
	default:
		return sc.KillProcess()
	}
}
