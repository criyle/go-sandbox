package container

import (
	"fmt"
	"syscall"
	"time"

	"github.com/criyle/go-sandbox/pkg/forkexec"
	"github.com/criyle/go-sandbox/pkg/unixsocket"
	"github.com/criyle/go-sandbox/runner"
)

func (c *containerServer) handleExecve(cmd *execCmd, msg unixsocket.Msg) error {
	var (
		files    []uintptr
		execFile uintptr
		cgroupFd uintptr
		cred     *syscall.Credential
	)
	// Keep cleanup for errors before Start. The closure observes the cleared
	// slice after Start, so a reused descriptor cannot be closed twice.
	defer func() { closeFds(msg.Fds) }()
	if cmd == nil {
		return c.sendErrorReply("handle: no parameter provided")
	}
	if len(msg.Fds) > 0 {
		files = intSliceToUintptr(msg.Fds)
		// don't leak fds to child
		closeOnExecFds(msg.Fds)
	}

	// if fexecve, then the first fd must be executable
	if cmd.FdExec {
		if len(files) == 0 {
			return c.sendErrorReply("handle: expected fexecve fd")
		}
		execFile = files[0]
		files = files[1:]
	}
	// if cgroupFd, then the cgroupFd follows
	if cmd.FdCgroup {
		if len(files) == 0 {
			return c.sendErrorReply("handle: expected cgroup fd")
		}
		cgroupFd = files[0]
		files = files[1:]
	}

	var env []string
	env = append(env, c.defaultEnv...)
	env = append(env, cmd.Env...)

	if len(cmd.Argv) > 0 {
		exePath, err := lookPath(cmd.Argv[0], env)
		if err != nil {
			return c.sendErrorReply("handle: %s: %v", cmd.Argv[0], err)
		}
		cmd.Argv[0] = exePath
	}

	synced := false
	syncPid := func(pid int) error {
		msg := unixsocket.Msg{
			Cred: &syscall.Ucred{
				Pid: int32(pid),
				Uid: uint32(syscall.Getuid()),
				Gid: uint32(syscall.Getgid()),
			},
		}
		if err := c.sendReply(reply{}, msg); err != nil {
			return fmt.Errorf("sync func: send reply: %w", err)
		}
		cmd, _, err := c.recvCmd()
		if err != nil {
			return fmt.Errorf("sync func: recv cmd: %w", err)
		}
		if cmd.Cmd == cmdKill {
			return fmt.Errorf("sync func: received kill")
		}
		synced = true
		return nil
	}
	var syncFunc func(pid int) error
	if !cmd.SyncAfter {
		syncFunc = syncPid
	}

	if c.Cred {
		cred = &syscall.Credential{
			Uid:         uint32(c.ContainerUID),
			Gid:         uint32(c.ContainerGID),
			NoSetGroups: true,
		}
	}
	r := forkexec.Runner{
		Args:       cmd.Argv,
		Env:        env,
		ExecFile:   execFile,
		RLimits:    cmd.RLimits,
		Files:      files,
		WorkDir:    c.WorkDir,
		NoNewPrivs: true,
		DropCaps:   true,
		SyncFunc:   syncFunc,
		Credential: cred,
		CTTY:       cmd.CTTY,
		// The child already inherits c.Seccomp from init.
		Seccomp:  c.WorkloadSeccomp.SockFprog(),
		CgroupFd: cgroupFd,
		// Give every exec its own IPC namespace so SysV IPC objects created by
		// one command cannot outlive it or be observed by later commands that
		// reuse this container. Processes forked by the workload still share
		// the namespace.
		CloneFlags:             syscall.CLONE_NEWIPC,
		UnshareCgroupAfterSync: c.UnshareCgroup,
	}
	// starts the runner, error is handled same as wait4 to make communication equal
	pid, err := r.Start()
	// The child has its own descriptors. Keeping the server copies open
	// while waiting for exit delays EOF and EPIPE on workload pipes.
	closeFds(msg.Fds)
	msg.Fds = nil
	if err != nil {
		s := "<nil>"
		if len(cmd.Argv) > 0 {
			s = cmd.Argv[0]
		}
		if err := c.sendErrorReply("start: %s: %v", s, err); err != nil {
			return err
		}
		// After the PID handshake the host calls waitForDone, which
		// sends cmdKill even when filter installation or exec fails.
		if synced {
			_, _, err := c.recvCmd()
			return err
		}
		return nil
	}
	if cmd.SyncAfter {
		if err := syncPid(1); err != nil {
			syscall.Kill(-pid, syscall.SIGKILL)

			c.waitPid <- pid
			ret := <-c.waitPidResult
			err := c.sendReply(convertReply(ret), unixsocket.Msg{})

			c.waitAll <- pid
			<-c.waitAllDone
			return err
		}
	}
	return c.handleExecveStarted(pid)
}

func (c *containerServer) handleExecveStarted(pid int) error {
	// At this point, either recv kill / send result would be happened
	// host -> container: kill
	// container -> host: result
	// container -> host: done

	// Let's register a wait event
	c.waitPid <- pid

	var ret waitPidResult
	select {
	case <-c.done: // socket error happened
		return c.err

	case <-c.recvCh: // kill cmd received
		syscall.Kill(-pid, syscall.SIGKILL)
		ret = <-c.waitPidResult
		c.waitAll <- pid

		if err := c.sendReply(convertReply(ret), unixsocket.Msg{}); err != nil {
			return err
		}

	case ret = <-c.waitPidResult: // child process returned
		c.waitAll <- pid

		if err := c.sendReply(convertReply(ret), unixsocket.Msg{}); err != nil {
			return err
		}
		if _, _, err := c.recvCmd(); err != nil { // kill cmd received
			return err
		}
	}
	<-c.waitAllDone
	return nil
}

func convertReply(ret waitPidResult) reply {
	if ret.Err != nil {
		return reply{
			Error: &errorReply{
				Msg: fmt.Sprintf("execve: wait4: %v", ret.Err),
			},
		}
	}

	waitStatus := ret.WaitStatus
	rusage := ret.Rusage

	status := runner.StatusNormal
	userTime := time.Duration(rusage.Utime.Nano()) // ns
	userMem := runner.Size(rusage.Maxrss << 10)    // bytes
	switch {
	case waitStatus.Exited():
		exitStatus := waitStatus.ExitStatus()
		if exitStatus != 0 {
			status = runner.StatusNonzeroExitStatus
		}
		return reply{
			ExecReply: &execReply{
				Status:     status,
				ExitStatus: exitStatus,
				Time:       userTime,
				Memory:     userMem,
				ExitTimeNS: ret.ExitTimeNS,
			},
		}

	case waitStatus.Signaled():
		switch waitStatus.Signal() {
		// kill signal treats as TLE
		case syscall.SIGXCPU, syscall.SIGKILL:
			status = runner.StatusTimeLimitExceeded
		case syscall.SIGXFSZ:
			status = runner.StatusOutputLimitExceeded
		case syscall.SIGSYS:
			status = runner.StatusDisallowedSyscall
		default:
			status = runner.StatusSignalled
		}
		return reply{
			ExecReply: &execReply{
				ExitStatus: int(waitStatus.Signal()),
				Status:     status,
				Time:       userTime,
				Memory:     userMem,
				ExitTimeNS: ret.ExitTimeNS,
			},
		}

	default:
		return reply{
			Error: &errorReply{
				Msg: fmt.Sprintf("execve: unknown status: %v", waitStatus),
			},
		}
	}
}
