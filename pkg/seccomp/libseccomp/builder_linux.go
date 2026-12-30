package libseccomp

import (
	"fmt"
	"syscall"

	"github.com/criyle/go-sandbox/pkg/seccomp"
	sc "github.com/criyle/go-seccomp"
	"golang.org/x/net/bpf"
)

// Builder is used to build the filter
type Builder struct {
	Allow, Trace []string
	Default      Action
}

// Build compiles the allow list before the trace list, preserving
// first-match behavior when a name occurs in both.
func (b *Builder) Build() (seccomp.Filter, error) {
	if !isValidAction(b.Default) {
		return nil, fmt.Errorf("invalid default seccomp action: %d", b.Default)
	}
	if nativeErr != nil {
		return nil, nativeErr
	}
	policy := sc.Policy{Default: ToSeccompAction(b.Default)}
	for _, g := range []sc.Group{
		{Action: sc.Allow(), Names: b.Allow},
		{Action: sc.Trace(0), Names: b.Trace},
	} {
		if len(g.Names) == 0 {
			continue
		}
		// The legacy builder rejected duplicate syscalls within each list.
		seen := make(map[uint32]bool, len(g.Names))
		for _, name := range g.Names {
			nr, ok := native.Number(name)
			if !ok {
				return nil, fmt.Errorf("unknown %s syscall %q", native, name)
			}
			if seen[nr] {
				return nil, fmt.Errorf("duplicate syscall %q", name)
			}
			seen[nr] = true
		}
		policy.Groups = append(policy.Groups, g)
	}
	filter, err := policy.CompileFor(native)
	if err != nil {
		return nil, err
	}
	return seccomp.Filter(filter), nil
}

// ExportBPF convert libseccomp filter to kernel readable BPF content
func ExportBPF(filter []bpf.Instruction) (seccomp.Filter, error) {
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return nil, err
	}
	return sockFilter(raw), nil
}

func sockFilter(raw []bpf.RawInstruction) []syscall.SockFilter {
	filter := make([]syscall.SockFilter, 0, len(raw))
	for _, instruction := range raw {
		filter = append(filter, syscall.SockFilter{
			Code: instruction.Op,
			Jt:   instruction.Jt,
			Jf:   instruction.Jf,
			K:    instruction.K,
		})
	}
	return filter
}
