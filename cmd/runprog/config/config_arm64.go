package config

// This file includes configs for the run program settings

var (
	// AArch64 lacks the legacy syscall entry points used by the other ABIs.
	archForkSyscalls, archGetdents, archCompilerSyscalls []string

	archReadableFiles = []string{
		"/lib/aarch64-linux-gnu/",
		"/usr/lib/aarch64-linux-gnu/",
	}

	archSyscallAllows = []string{
		"getrlimit", "mmap", "fadvise64",
	}

	archSyscallTraces = []string{
		"fstatat",
	}
)
