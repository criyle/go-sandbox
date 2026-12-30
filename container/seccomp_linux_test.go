package container

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/criyle/go-sandbox/pkg/seccomp"
	"github.com/criyle/go-sandbox/runner"
	sc "github.com/criyle/go-seccomp"
	"golang.org/x/sys/unix"
)

func TestWorkloadSeccomp(t *testing.T) {
	deny := func(name string) seccomp.Filter {
		f, err := (sc.Policy{Default: sc.Allow(), Groups: []sc.Group{{Names: []string{name}, Action: sc.Errno(unix.EPERM)}}}).Compile()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, unshare := range []bool{false, true} {
		t.Run(fmt.Sprintf("unshare=%t", unshare), func(t *testing.T) {
			// Deny execve in the child so the result is independent of the
			// program's runtime and the host's existing filters.
			m, err := (&Builder{Root: t.TempDir(), UnshareCgroupBeforeExec: unshare, WorkloadSeccomp: deny("execve")}).Build()
			if err != nil {
				t.Fatal(err)
			}
			defer m.Destroy()
			for _, after := range []bool{false, true} {
				param := successParam
				param.SyncAfterExec = after
				r := m.Execve(context.Background(), param)
				if r.Status != runner.StatusRunnerError || !strings.Contains(r.Error, "operation not permitted") {
					t.Fatalf("syncAfter=%t: %v %s", after, r.Status, r.Error)
				}
			}
		})
	}
	t.Run("installation failure", func(t *testing.T) {
		m, err := (&Builder{Root: t.TempDir(), Seccomp: deny("seccomp"), WorkloadSeccomp: deny("unshare")}).Build()
		if err != nil {
			t.Fatal(err)
		}
		defer m.Destroy()
		r := m.Execve(context.Background(), successParam)
		if r.Status != runner.StatusRunnerError || !strings.Contains(strings.ToLower(r.Error), "seccomp") {
			t.Fatalf("unexpected result: %v %s", r.Status, r.Error)
		}
	})
}

func TestOversizedSeccomp(t *testing.T) {
	oversized := make(seccomp.Filter, unix.BPF_MAXINSNS+1)
	for _, b := range []*Builder{{Seccomp: oversized}, {WorkloadSeccomp: oversized}} {
		if _, err := b.Build(); err == nil || !strings.Contains(err.Error(), "BPF_MAXINSNS") {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}
