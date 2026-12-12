//go:build linux || darwin

package gadget

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"muse-helper/internal/model"
)

func TestProcessGroupCancellationAndBackgroundCleanup(t *testing.T) {
	acct, err := resolveAccount("", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, cancelCommand := range []bool{true, false} {
		t.Run(strconv.FormatBool(cancelCommand), func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// Publish the ordinary background child's PID before the shell exits
			// or is canceled. Neither child should survive operation completion.
			script := "sleep 30 & child=$!; echo $child > child.pid; "
			if cancelCommand {
				script += "wait"
			} else {
				script += "exit 0"
			}
			cmd := exec.CommandContext(ctx, "/bin/bash", "-c", script)
			cmd.Dir = dir
			cmd.Env = acct.environment()
			finish, err := startProcess(cmd, acct)
			if err != nil {
				t.Fatal(err)
			}
			defer finish()
			pidFile := filepath.Join(dir, "child.pid")
			deadline := time.Now().Add(3 * time.Second)
			var childPID int
			for time.Now().Before(deadline) {
				data, readErr := os.ReadFile(pidFile)
				if readErr == nil {
					childPID, _ = strconv.Atoi(strings.TrimSpace(string(data)))
					if childPID > 0 {
						break
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
			if childPID <= 0 {
				cancel()
				_ = cmd.Wait()
				t.Fatal("background child did not start")
			}
			// Always clean up a regression failure without leaving a test process.
			t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })
			if cancelCommand {
				cancel()
			}
			waited := make(chan error, 1)
			go func() { waited <- cmd.Wait() }()
			select {
			case <-waited:
			case <-time.After(3 * time.Second):
				cancel()
				finish()
				<-waited
				t.Fatal("shell did not exit after cancellation")
			}
			finish()
			// Process reaping belongs to init after its parent has been killed.
			// A zombie is terminated even if init has not reaped it yet.
			deadline = time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if processTerminated(childPID) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("background child survived command completion")
		})
	}
}

func processTerminated(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true
	}
	result, err := exec.Command("/bin/ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	return err != nil || strings.HasPrefix(strings.TrimSpace(string(result)), "Z")
}

func TestRunAsRejectsRootAndUnprivilegedSwitch(t *testing.T) {
	if _, err := resolveAccount("root", true); err == nil {
		t.Fatal("dangerous root run-as accepted")
	}
	if os.Geteuid() != 0 {
		if _, err := resolveAccount("root", false); err == nil {
			t.Fatal("unprivileged identity switch accepted")
		}
	}
}

func TestFileFIFORejectedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("filesystem has no FIFO support: %v", err)
	}
	params, _ := json.Marshal(map[string]any{"path": fifo})
	started := time.Now()
	result := runFileOperation(fileRequest{Root: dir, Operation: "file.read", Params: params})
	if result["ok"] != false || time.Since(started) > time.Second {
		t.Fatal("FIFO read was accepted or blocked")
	}
	// The executor must also refuse FIFO roots as a working directory.
	if _, err := NewExecutor(model.GadgetConfig{Root: fifo, AllowFileRead: true}); err == nil {
		t.Fatal("FIFO root accepted")
	}
}
