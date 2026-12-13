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
	if dir := os.Getenv("GADGET_TEST_FIFO_DIR"); dir != "" {
		checkFIFOPath(t, dir, os.Getenv("GADGET_TEST_FIFO_CASE"))
		return
	}
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("filesystem has no FIFO support: %v", err)
	}
	if err := os.Symlink("pipe", filepath.Join(dir, "pipe-link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file-read", "executor-root", "worker-root", "upload-parent", "executor-link-root", "worker-link-root", "upload-link-parent", "directory-open", "nested-directory-open"} {
		t.Run(name, func(t *testing.T) {
			// Isolate potentially blocking opens so a regression fails promptly
			// and is killed, rather than hanging the whole CI package for minutes.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFileFIFORejectedWithoutBlocking$")
			cmd.Env = append(os.Environ(), "GADGET_TEST_FIFO_DIR="+dir, "GADGET_TEST_FIFO_CASE="+name)
			output, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatal("FIFO path check blocked past its deadline")
			}
			if err != nil {
				t.Fatalf("FIFO path check failed: %v\n%s", err, output)
			}
		})
	}
}

func checkFIFOPath(t *testing.T, dir, mode string) {
	t.Helper()
	fifo := filepath.Join(dir, "pipe")
	if strings.Contains(mode, "link") {
		fifo = filepath.Join(dir, "pipe-link")
	}
	switch mode {
	case "executor-root", "executor-link-root":
		if executor, err := NewExecutor(model.GadgetConfig{Root: fifo, AllowFileRead: true}); err == nil {
			executor.Close()
			t.Fatal("FIFO root accepted")
		} else if err.Error() != "Gadget 文件根目录不可访问" {
			t.Fatalf("root type check was not reached: %v", err)
		}
		return
	case "directory-open", "nested-directory-open":
		// Model a directory replaced by a FIFO after the Stat precheck: the
		// directory-only open itself must also reject it without blocking.
		var opened *os.Root
		var err error
		if mode == "directory-open" {
			opened, err = os.OpenRoot(directoryOnlyPath(fifo))
		} else {
			root, openErr := openDirectory(dir)
			if openErr != nil {
				t.Fatal(openErr)
			}
			defer root.Close()
			opened, err = root.OpenRoot(directoryOnlyPath("pipe"))
		}
		if err == nil {
			opened.Close()
			t.Fatal("directory-only open accepted FIFO")
		}
		return
	}
	request := fileRequest{Root: dir, Operation: "file.read"}
	params := map[string]any{"path": fifo}
	switch mode {
	case "file-read":
	case "worker-root", "worker-link-root":
		request.Root = fifo
		params["path"] = filepath.Join(fifo, "file")
	case "upload-parent", "upload-link-parent":
		request.Operation = "file.write"
		request.Partial = ".musegadget-00112233445566778899aabbccddeeff.partial"
		params = map[string]any{"path": filepath.Join(fifo, "file"), "data_b64": "", "final": true}
	default:
		t.Fatal("unknown FIFO test case")
	}
	request.Params, _ = json.Marshal(params)
	if result := runFileOperation(request); result["ok"] != false {
		t.Fatalf("FIFO operation accepted: %v", result)
	}
}
