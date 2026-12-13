//go:build unix

package fsutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenRegularFIFORejectedWithoutBlocking(t *testing.T) {
	const fifoEnv = "MUSEHELPER_TEST_REGULAR_FIFO"
	if fifo := os.Getenv(fifoEnv); fifo != "" {
		for _, name := range []string{fifo, fifo + "-link"} {
			for _, open := range []func(string) (*os.File, error){OpenRegular, openRegular} {
				// Calling the actual open separately exercises a FIFO replacing
				// a regular file between the precheck and descriptor creation.
				if f, err := open(name); err == nil {
					f.Close()
					t.Fatal("FIFO input accepted")
				}
			}
		}
		return
	}
	fifo := filepath.Join(t.TempDir(), "input.fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("filesystem has no FIFO support: %v", err)
	}
	if err := os.Symlink(fifo, fifo+"-link"); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestOpenRegularFIFORejectedWithoutBlocking$", "-test.timeout=4s")
	cmd.Env = append(os.Environ(), fifoEnv+"="+fifo)
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("FIFO input open blocked")
	}
	if err != nil {
		t.Fatalf("FIFO rejection failed: %v\n%s", err, output)
	}
}
