package config

// This file includes configs for the run program settings

var (
	archForkSyscalls     = []string{"fork", "vfork"}
	archGetdents         = []string{"getdents"}
	archCompilerSyscalls = []string{"fork", "vfork", "getdents", "pipe", "rename", "chmod", "mkdir"}

	archReadableFiles = []string{
		"/lib/x86_64-linux-gnu/",
		"/usr/lib/x86_64-linux-gnu/",
	}

	archSyscallAllows = []string{
		"getrlimit", "mmap", "fadvise64",

		"dup2",
		"time",
		"arch_prctl",
	}

	archSyscallTraces = []string{
		"open",
		"unlink",
		"readlink",
		"lstat",
		"stat",
		"access",
		"newfstatat",
	}
)
