//go:build windows

package gadget

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type commandAccount struct {
	Name, Home string
	Switch     bool
}

func RunAsSupported() bool { return false }
func resolveAccount(name string, dangerous bool) (commandAccount, error) {
	current, err := user.Current()
	if err != nil {
		return commandAccount{}, errors.New("无法读取当前系统用户")
	}
	if name != "" && !strings.EqualFold(name, current.Username) {
		return commandAccount{}, errors.New("Windows 只支持当前服务用户作为 run-as")
	}
	return commandAccount{Name: current.Username, Home: current.HomeDir}, nil
}
func (a commandAccount) environment() []string {
	result := []string{"USERPROFILE=" + a.Home, "USERNAME=" + a.Name}
	for _, k := range []string{"SystemRoot", "WINDIR", "ComSpec", "PATH", "PATHEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			result = append(result, k+"="+v)
		}
	}
	return result
}
func commandShell(command string) (string, []string) {
	return "cmd.exe", []string{"/d", "/s", "/c", command}
}
func noFollowNonblockFlags() int { return 0 }

// Start suspended so even the first child instruction cannot escape its job.
// Closing or cancelling the job kills all descendants, including background work.
func startProcess(cmd *exec.Cmd, account commandAccount) (func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	var jobMu sync.Mutex
	jobClosed := false
	closeJob := func() error {
		jobMu.Lock()
		defer jobMu.Unlock()
		if jobClosed {
			return nil
		}
		jobClosed = true
		return windows.CloseHandle(job)
	}
	finish := func() { _ = closeJob() }
	var cancelled atomic.Bool
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED, HideWindow: true}
	cmd.Cancel = func() error {
		cancelled.Store(true)
		return closeJob()
	}
	if err = cmd.Start(); err != nil {
		finish()
		return nil, err
	}
	abort := func(cause error) (func(), error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		finish()
		return nil, cause
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return abort(err)
	}
	// Cancel may run as soon as Start returns. Never use a handle after the
	// cancellation path closes it (the OS can immediately reuse its value).
	jobMu.Lock()
	if jobClosed {
		err = context.Canceled
	} else {
		err = windows.AssignProcessToJobObject(job, process)
	}
	jobMu.Unlock()
	windows.CloseHandle(process)
	if err != nil {
		return abort(err)
	}
	if cancelled.Load() {
		return abort(context.Canceled)
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return abort(err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	err = windows.Thread32First(snapshot, &entry)
	for err == nil {
		if entry.OwnerProcessID == uint32(cmd.Process.Pid) {
			thread, openErr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, entry.ThreadID)
			if openErr != nil {
				return abort(openErr)
			}
			_, resumeErr := windows.ResumeThread(thread)
			windows.CloseHandle(thread)
			if resumeErr != nil {
				return abort(resumeErr)
			}
			return finish, nil
		}
		err = windows.Thread32Next(snapshot, &entry)
	}
	return abort(errors.New("suspended command thread is unavailable"))
}
