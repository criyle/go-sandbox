//go:build integration && (amd64 || arm64 || arm)

package ptrace

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/criyle/go-sandbox/pkg/forkexec"
	"github.com/criyle/go-sandbox/pkg/seccomp"
	"github.com/criyle/go-sandbox/pkg/seccomp/libseccomp"
	"github.com/criyle/go-sandbox/ptracer"
	"github.com/criyle/go-sandbox/runner"
	sc "github.com/criyle/go-seccomp"
	"golang.org/x/sys/unix"
)

// The tracee is a fresh copy of this test binary. Use real syscalls so
// libc caching and the Go runtime cannot hide missing seccomp events.
func TestSeccompTracee(t *testing.T) {
	mode := os.Getenv("SANDBOX_TEST_TRACEE")
	if mode == "" {
		t.Skip("tracee helper")
	}
	if path := os.Getenv("SANDBOX_TEST_PATH"); path != "" {
		fd, err := unix.Openat(unix.AT_FDCWD, path, unix.O_RDONLY, 0)
		if err == nil {
			unix.Close(fd)
		}
		if err != unix.EACCES {
			t.Fatalf("openat returned %v, want EACCES", err)
		}
	}
	_, _, errno := unix.RawSyscall(unix.SYS_GETPGID, 0, 0, 0)
	if mode == "kill" {
		t.Fatal("tracee survived a forbidden call")
	}
	if errno != 0 {
		t.Fatalf("getpgid returned %v", errno)
	}
}

type integrationHandler struct {
	noopHandler
	path         string
	reads, calls int
	action       ptracer.TraceAction
}

func (h *integrationHandler) CheckRead(path string) ptracer.TraceAction {
	if path == h.path {
		h.reads++
		return ptracer.TraceBan
	}
	return ptracer.TraceAllow
}

func (h *integrationHandler) CheckSyscall(name string) ptracer.TraceAction {
	if name == "getpgid" {
		h.calls++
		return h.action
	}
	return ptracer.TraceAllow
}

func TestBuilderPtrace(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/input"
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	filter, err := (&libseccomp.Builder{
		Allow:   []string{"read", "write", "close"},
		Trace:   []string{"execve", "openat", "getpgid"},
		Default: libseccomp.ActionAllow,
	}).Build()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode   string
		action ptracer.TraceAction
		want   runner.Status
	}{
		{"allow", ptracer.TraceAllow, runner.StatusNormal},
		{"kill", ptracer.TraceKill, runner.StatusDisallowedSyscall},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			h := &integrationHandler{path: path, action: tc.action}
			r := Runner{
				Args:    []string{exe, "-test.run=^TestSeccompTracee$"},
				Env:     []string{"SANDBOX_TEST_TRACEE=" + tc.mode, "SANDBOX_TEST_PATH=" + path, "GOMAXPROCS=1"},
				Files:   []uintptr{0, 1, 2},
				Handler: h,
				Seccomp: filter,
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			result := r.Run(ctx)
			if result.Status != tc.want || h.reads != 1 || h.calls != 1 {
				t.Fatalf("result %v, traced reads=%d getpgid=%d", result, h.reads, h.calls)
			}
		})
	}
}

type eventRecorder struct {
	msg   uint
	calls int
	err   error
}

func (*eventRecorder) Debug(...any) {}
func (h *eventRecorder) Handle(ctx *ptracer.Context) ptracer.TraceAction {
	h.calls++
	h.msg, h.err = unix.PtraceGetEventMsg(ctx.Pid)
	return ptracer.TraceAllow
}

func TestSeccompTraceData(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const tag = 0xbeef
	raw, err := (sc.Policy{Default: sc.Allow(), Groups: []sc.Group{{Action: sc.Trace(tag), Names: []string{"getpgid"}}}}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	h := new(eventRecorder)
	tracer := ptracer.Tracer{Handler: h, Runner: &forkexec.Runner{
		Args:    []string{exe, "-test.run=^TestSeccompTracee$"},
		Env:     []string{"SANDBOX_TEST_TRACEE=allow", "GOMAXPROCS=1"},
		Files:   []uintptr{0, 1, 2},
		Ptrace:  true,
		Seccomp: seccomp.Filter(raw).SockFprog(),
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result := tracer.Trace(ctx)
	if result.Status != runner.StatusNormal || h.calls != 1 || h.err != nil || h.msg != tag {
		t.Fatalf("result %v, events=%d message=%#x err=%v", result, h.calls, h.msg, h.err)
	}
}
