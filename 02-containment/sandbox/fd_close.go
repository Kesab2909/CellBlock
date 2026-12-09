package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"syscall"
	"time"
)

const (
	// TimeoutExitCode matches standard timeout(1) when a process is killed on deadline expiration.
	TimeoutExitCode = 124

	defaultProcFDDir = "/proc/self/fd"
	fallbackMaxFD    = 1024
)

// WatchdogResult summarizes the outcome of a bounded child process execution.
type WatchdogResult struct {
	ExitCode int
	TimedOut bool
	Duration time.Duration
}

// ListOpenFDs returns a sorted slice of open numeric file descriptors in procFDDir.
func ListOpenFDs(procFDDir string) ([]int, error) {
	if procFDDir == "" {
		procFDDir = defaultProcFDDir
	}
	entries, err := os.ReadDir(procFDDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procFDDir, err)
	}

	fds := make([]int, 0, len(entries))
	for _, entry := range entries {
		fd, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || fd < 0 {
			continue
		}
		fds = append(fds, fd)
	}
	sort.Ints(fds)
	return fds, nil
}

// MarkInheritedFDsCloseOnExec sets FD_CLOEXEC on every open descriptor >= 3 not in keepFDs.
// This prevents child exec calls from inheriting parent descriptors without disturbing Go's runtime FDs.
func MarkInheritedFDsCloseOnExec(keepFDs []int) (int, error) {
	keep := make(map[int]bool, len(keepFDs))
	for _, fd := range keepFDs {
		keep[fd] = true
	}

	fds, err := ListOpenFDs(defaultProcFDDir)
	if err != nil {
		fds = make([]int, 0, fallbackMaxFD-2)
		for fd := 3; fd <= fallbackMaxFD; fd++ {
			fds = append(fds, fd)
		}
	}

	marked := 0
	var st syscall.Stat_t
	for _, fd := range fds {
		if fd < 3 || keep[fd] {
			continue
		}
		if fstatErr := syscall.Fstat(fd, &st); fstatErr != nil {
			continue
		}
		syscall.CloseOnExec(fd)
		marked++
	}
	return marked, nil
}

// CloseFDsAbove closes all open descriptors >= minFD not present in keepFDs.
func CloseFDsAbove(minFD int, keepFDs map[int]bool) int {
	fds, err := ListOpenFDs(defaultProcFDDir)
	if err != nil {
		fds = make([]int, 0, fallbackMaxFD-minFD+1)
		for fd := minFD; fd <= fallbackMaxFD; fd++ {
			fds = append(fds, fd)
		}
	}

	closedCount := 0
	for _, fd := range fds {
		if fd < minFD || keepFDs[fd] {
			continue
		}
		if closeErr := syscall.Close(fd); closeErr == nil {
			closedCount++
		}
	}
	return closedCount
}

// EnsureProcHidePID remounts /proc with hidepid=2 via runner.
// When strict is false, remount failures degrade gracefully (applied=false, err=nil).
func EnsureProcHidePID(ctx context.Context, runner CommandRunner, strict bool) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		runner = ExecRunner{}
	}

	if _, err := runner.Run(ctx, "mount", "-o", "remount,hidepid=2", "/proc"); err != nil {
		if strict {
			return false, fmt.Errorf("remount /proc hidepid=2: %w", err)
		}
		return false, nil
	}
	return true, nil
}

// RunWithWatchdog starts cmd under a bounded timeout and kills the entire process group
// on timeout or cancellation.
func RunWithWatchdog(ctx context.Context, cmd *exec.Cmd, maxDuration time.Duration) (WatchdogResult, error) {
	if cmd == nil {
		return WatchdogResult{ExitCode: -1}, errors.New("cmd must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if maxDuration > 0 {
		runCtx, cancel = context.WithTimeout(ctx, maxDuration)
		defer cancel()
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return WatchdogResult{ExitCode: -1, Duration: time.Since(start)}, fmt.Errorf("start command: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case err := <-waitCh:
		dur := time.Since(start)
		if err == nil {
			return WatchdogResult{ExitCode: 0, TimedOut: false, Duration: dur}, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return WatchdogResult{ExitCode: exitErr.ExitCode(), Duration: dur}, err
		}
		return WatchdogResult{ExitCode: -1, Duration: dur}, err

	case <-runCtx.Done():
		killProcessGroup(cmd)
		<-waitCh
		dur := time.Since(start)
		timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded)
		exitCode := -1
		if timedOut {
			exitCode = TimeoutExitCode
		}
		return WatchdogResult{
			ExitCode: exitCode,
			TimedOut: timedOut,
			Duration: dur,
		}, runCtx.Err()
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if cmd.SysProcAttr != nil && (cmd.SysProcAttr.Setsid || cmd.SysProcAttr.Setpgid) && pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return
		}
	}
	_ = cmd.Process.Kill()
}
