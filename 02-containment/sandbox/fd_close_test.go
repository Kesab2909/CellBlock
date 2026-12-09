package sandbox

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestListOpenFDs(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"0", "1", "2", "10", "not-an-fd"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	fds, err := ListOpenFDs(dir)
	if err != nil {
		t.Fatalf("ListOpenFDs error: %v", err)
	}
	want := []int{0, 1, 2, 10}
	if !reflect.DeepEqual(fds, want) {
		t.Errorf("ListOpenFDs = %v, want %v", fds, want)
	}

	// Default /proc/self/fd on Linux should succeed and include 0, 1, 2.
	selfFDs, err := ListOpenFDs("")
	if err != nil {
		t.Fatalf("ListOpenFDs(\"\") error: %v", err)
	}
	if len(selfFDs) < 3 {
		t.Errorf("expected at least 3 open FDs in /proc/self/fd, got %v", selfFDs)
	}
}

func TestMarkInheritedFDsCloseOnExec_And_CloseFDsAbove(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe error: %v", err)
	}
	defer r.Close()
	defer w.Close()

	rFD := int(r.Fd())
	wFD := int(w.Fd())

	marked, err := MarkInheritedFDsCloseOnExec([]int{wFD})
	if err != nil {
		t.Fatalf("MarkInheritedFDsCloseOnExec error: %v", err)
	}
	if marked == 0 {
		t.Fatal("expected at least 1 FD to be marked FD_CLOEXEC")
	}

	// rFD should have FD_CLOEXEC set.
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(rFD), syscall.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("fcntl F_GETFD(%d) errno: %v", rFD, errno)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("expected FD_CLOEXEC to be set on fd %d", rFD)
	}

	// CloseFDsAbove should close rFD while preserving wFD when wFD is in keepFDs.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 2 error: %v", err)
	}
	r2FD := int(r2.Fd())
	w2FD := int(w2.Fd())
	defer w2.Close()

	// Keep every currently open FD except r2FD.
	openFDs, err := ListOpenFDs("")
	if err != nil {
		t.Fatalf("ListOpenFDs error: %v", err)
	}
	keep := make(map[int]bool, len(openFDs))
	for _, fd := range openFDs {
		if fd != r2FD {
			keep[fd] = true
		}
	}

	closed := CloseFDsAbove(r2FD, keep)
	if closed != 1 {
		t.Errorf("CloseFDsAbove closed = %d, want 1", closed)
	}

	var st syscall.Stat_t
	if fstatErr := syscall.Fstat(r2FD, &st); fstatErr == nil {
		t.Errorf("expected fd %d to be closed, but Fstat succeeded", r2FD)
	}
	if fstatErr := syscall.Fstat(w2FD, &st); fstatErr != nil {
		t.Errorf("expected kept fd %d to remain open, Fstat err = %v", w2FD, fstatErr)
	}
}

func TestEnsureProcHidePID(t *testing.T) {
	runner := &mockRunner{}
	applied, err := EnsureProcHidePID(context.Background(), runner, true)
	if err != nil || !applied {
		t.Fatalf("EnsureProcHidePID(success) = (%v, %v), want (true, nil)", applied, err)
	}
	if len(runner.calls) != 1 || runner.calls[0].String() != "mount -o remount,hidepid=2 /proc" {
		t.Errorf("unexpected mount call: %+v", runner.calls)
	}

	failRunner := &mockRunner{
		fn: func(call recordedCall) ([]byte, error) {
			return []byte("mount: /proc: permission denied"), errors.New("exit status 32")
		},
	}

	// strict=false degrades gracefully.
	applied, err = EnsureProcHidePID(context.Background(), failRunner, false)
	if err != nil || applied {
		t.Fatalf("EnsureProcHidePID(non-strict failure) = (%v, %v), want (false, nil)", applied, err)
	}

	// strict=true fails closed.
	applied, err = EnsureProcHidePID(context.Background(), failRunner, true)
	if err == nil || applied {
		t.Fatalf("EnsureProcHidePID(strict failure) = (%v, %v), want (false, non-nil)", applied, err)
	}
}

func TestRunWithWatchdog(t *testing.T) {
	ctx := context.Background()

	// Normal exit 0
	res, err := RunWithWatchdog(ctx, exec.Command("true"), 2*time.Second)
	if err != nil || res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("RunWithWatchdog(true) = (%+v, %v), want ExitCode=0 TimedOut=false err=nil", res, err)
	}

	// Non-zero exit 7
	res, err = RunWithWatchdog(ctx, exec.Command("sh", "-c", "exit 7"), 2*time.Second)
	if err == nil || res.ExitCode != 7 || res.TimedOut {
		t.Fatalf("RunWithWatchdog(exit 7) = (%+v, %v), want ExitCode=7 TimedOut=false err!=nil", res, err)
	}

	// Timeout kills entire process group cleanly
	cmd := exec.Command("sh", "-c", "sleep 30 & wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	res, err = RunWithWatchdog(ctx, cmd, 100*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if !res.TimedOut || res.ExitCode != TimeoutExitCode {
		t.Fatalf("RunWithWatchdog(timeout) = %+v, want TimedOut=true ExitCode=%d", res, TimeoutExitCode)
	}
	if res.Duration > 2*time.Second {
		t.Errorf("watchdog took too long to kill process group: %v", res.Duration)
	}
}
