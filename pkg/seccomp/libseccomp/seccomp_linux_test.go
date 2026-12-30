package libseccomp

import (
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/criyle/go-sandbox/pkg/seccomp"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

var (
	defaultSyscallAllows = []string{
		"read", "write", "readv", "writev", "close", "fstat", "lseek", "dup", "dup2", "dup3", "ioctl", "fcntl", "fadvise64",
		"mmap", "mprotect", "munmap", "brk", "mremap", "msync", "mincore", "madvise",
		"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "rt_sigpending", "sigaltstack",
		"getcwd", "exit", "exit_group", "arch_prctl",
		"gettimeofday", "getrlimit", "getrusage", "times", "time", "clock_gettime", "restart_syscall",
	}

	defaultSyscallTraces = []string{
		"execve", "open", "openat", "unlink", "unlinkat", "readlink", "readlinkat", "lstat", "stat", "access", "faccessat",
	}
)

func TestBuildFilter(t *testing.T) {
	_, err := buildFilterMock()
	if err != nil {
		t.Error("BuildFilter failed")
	}
}

// BenchmarkBuildDefaultFilter is about 0.2ms/op
func BenchmarkBuildDefaultFilter(b *testing.B) {
	for b.Loop() {
		builder := Builder{
			Allow:   defaultSyscallAllows,
			Trace:   defaultSyscallTraces,
			Default: ActionTrace,
		}
		if _, err := builder.Build(); err != nil {
			b.Fatal(err)
		}
	}
}

func buildFilterMock() (seccomp.Filter, error) {
	b := Builder{
		Allow:   []string{"read"},
		Trace:   []string{"execve"},
		Default: ActionTrace,
	}
	return b.Build()
}

func TestBuildRejectsInvalidDefaultAction(t *testing.T) {
	_, err := (&Builder{Default: 0}).Build()
	if err == nil {
		t.Fatal("Build accepted an invalid default action")
	}
}

func TestBuilderDecisions(t *testing.T) {
	for action, want := range map[Action]uint32{
		ActionKill:  unix.SECCOMP_RET_KILL_PROCESS,
		ActionTrace: unix.SECCOMP_RET_TRACE,
		ActionErrno: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM),
		ActionAllow: unix.SECCOMP_RET_ALLOW,
	} {
		for _, lists := range []bool{false, true} {
			b := Builder{Default: action}
			expected := map[uint32]uint32{unix.SYS_READ: want, unix.SYS_WRITE: want, unix.SYS_CLOSE: want}
			if lists {
				b.Allow = []string{"read"}
				b.Trace = []string{"read", "write"}
				expected[unix.SYS_READ] = unix.SECCOMP_RET_ALLOW
				expected[unix.SYS_WRITE] = unix.SECCOMP_RET_TRACE
			}
			filter, err := b.Build()
			if err != nil {
				t.Fatal(err)
			}
			raw := make([]bpf.RawInstruction, len(filter))
			for i, s := range filter {
				raw[i] = bpf.RawInstruction{Op: s.Code, Jt: s.Jt, Jf: s.Jf, K: s.K}
			}
			ins, ok := bpf.Disassemble(raw)
			if !ok {
				t.Fatal("invalid BPF")
			}
			vm, err := bpf.NewVM(ins)
			if err != nil {
				t.Fatal(err)
			}
			audit := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64, "arm": unix.AUDIT_ARCH_ARM, "386": unix.AUDIT_ARCH_I386}
			for nr, result := range expected {
				data := make([]byte, 64)
				binary.BigEndian.PutUint32(data, nr)
				binary.BigEndian.PutUint32(data[4:], audit[runtime.GOARCH])
				got, err := vm.Run(data)
				if err != nil || uint32(got) != result {
					t.Errorf("default=%d lists=%v nr=%d got %#x, %v want %#x", action, lists, nr, got, err, result)
				}
			}
		}
	}
}

func TestBuilderRejectsInvalidNames(t *testing.T) {
	for _, names := range [][]string{{"unknown_syscall"}, {"read", "read"}} {
		b := Builder{Default: ActionAllow, Trace: names}
		if filter, err := b.Build(); err == nil || filter != nil {
			t.Fatalf("accepted %v", names)
		}
	}
}

func TestSyscallNames(t *testing.T) {
	if name, err := ToSyscallName(unix.SYS_OPENAT); err != nil || name != "openat" {
		t.Fatalf("openat lookup: %q %v", name, err)
	}
	if runtime.GOARCH == "arm64" {
		if name, err := ToSyscallName(79); err != nil || name != "fstatat" {
			t.Fatalf("arm64 alias: %q %v", name, err)
		}
	}
	if _, err := ToSyscallName(^uint(0)); err == nil {
		t.Fatal("unknown number accepted")
	}
	if wide := uint64(1)<<32 | unix.SYS_READ; uint64(uint(wide)) == wide {
		if _, err := ToSyscallName(uint(wide)); err == nil {
			t.Fatal("truncated syscall number")
		}
	}
}
