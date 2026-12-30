package forkexec

import (
	"syscall"
	"testing"
)

func TestSeccompSyncErrno(t *testing.T) {
	for _, tc := range []struct {
		result      uintptr
		errno, want syscall.Errno
	}{{0, 0, 0}, {123, 0, syscall.EBUSY}, {^uintptr(0), syscall.EINVAL, syscall.EINVAL}} {
		if got := seccompSyncErrno(tc.result, tc.errno); got != tc.want {
			t.Errorf("seccompSyncErrno(%d, %d) = %d, want %d", tc.result, tc.errno, got, tc.want)
		}
	}
}
