package config

import (
	"testing"

	"github.com/criyle/go-sandbox/pkg/seccomp/libseccomp"
)

func TestSeccompPresets(t *testing.T) {
	presets := []string{"default"}
	for name := range runptraceConfig {
		presets = append(presets, name)
	}
	for _, name := range presets {
		t.Run(name, func(t *testing.T) {
			for _, proc := range []bool{false, true} {
				_, allow, trace, _ := GetConf(name, "/work", []string{"/work/main"}, nil, nil, proc)
				for _, b := range []libseccomp.Builder{
					{Allow: allow, Trace: trace, Default: libseccomp.ActionKill},
					{Allow: allow, Trace: trace, Default: libseccomp.ActionTrace},
					{Allow: append(allow, trace...), Default: libseccomp.ActionKill},
				} {
					if _, err := b.Build(); err != nil {
						t.Fatalf("allowProc=%v: %v", proc, err)
					}
				}
			}
		})
	}
}
