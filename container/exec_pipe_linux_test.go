package container

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/criyle/go-sandbox/runner"
)

func TestExecPipeCloseBeforeExit(t *testing.T) {
	m := getEnv(t, nil)
	pipe := func(t *testing.T) (*os.File, *os.File) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}

	for _, name := range []string{"EOF", "EPIPE"} {
		t.Run(name, func(t *testing.T) {
			in, release := pipe(t)
			ready, out := pipe(t)
			r, w := pipe(t)
			child, peer, want := w, r, io.EOF
			if name == "EPIPE" {
				child, peer, want = r, w, syscall.EPIPE
			}

			// The shell closes the tested endpoint, signals readiness, then
			// waits for the host to finish checking the other end.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			result := m.Execve(ctx, ExecveParam{
				Args:          []string{"/bin/sh", "-c", "exec 2>&-; printf x; read ack"},
				Files:         []uintptr{in.Fd(), out.Fd(), child.Fd()},
				SyncAfterExec: true,
				SyncFunc: func(int) error {
					child.Close()
					out.Close()
					deadline, _ := ctx.Deadline()
					if err := ready.SetReadDeadline(deadline); err != nil {
						return err
					}
					var buf [1]byte
					if _, err := ready.Read(buf[:]); err != nil {
						return err
					}
					var err error
					if want == io.EOF {
						if err := peer.SetReadDeadline(deadline); err != nil {
							return err
						}
						_, err = peer.Read(buf[:])
					} else {
						_, err = peer.Write(buf[:])
					}
					if !errors.Is(err, want) {
						t.Errorf("before child exit: got %v, want %v", err, want)
					}
					_, err = release.WriteString("ok\n")
					return err
				},
			})
			if result.Status != runner.StatusNormal {
				t.Fatalf("exec: %v", result)
			}
		})
	}
}
