//go:build windows

package gadget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func processTerminated(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(process)
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == windows.WAIT_OBJECT_0
}

func TestWindowsJobCancellationAndDescendantCleanup(t *testing.T) {
	account, err := resolveAccount("", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"spawn-and-wait", "spawn-and-exit"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			params, _ := json.Marshal(map[string]any{"__gadget_test_file_worker": mode})
			input, _ := json.Marshal(fileRequest{Root: dir, Operation: "file.read", Params: params})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "gadget-exec")
			cmd.Dir = dir
			cmd.Env = account.environment()
			cmd.Stdin = bytes.NewReader(input)
			finish, err := startProcess(cmd, account)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				_ = cmd.Wait()
			}()
			// Even an exiting direct worker must leave its descendant in the
			// job until finish closes the job's final handle.
			pid, pidErr := waitTestWorkerPID(dir, make(chan struct{}))
			t.Cleanup(func() {
				cancel()
				finish()
				if pid > 0 && !processTerminated(pid) {
					if process, err := os.FindProcess(pid); err == nil {
						_ = process.Kill()
						_ = process.Release()
					}
				}
				<-finished
			})
			if pidErr != nil {
				t.Fatal(pidErr)
			}
			if mode == "spawn-and-wait" {
				cancel()
			}
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("Windows direct worker did not stop")
			}
			finish()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if processTerminated(pid) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("Windows descendant survived job close")
		})
	}
}
