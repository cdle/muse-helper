//go:build linux || darwin

package gadget

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

type commandAccount struct {
	Name, Home string
	UID, GID   uint32
	Switch     bool
}

func RunAsSupported() bool { return true }
func resolveAccount(name string, dangerous bool) (commandAccount, error) {
	var result commandAccount
	// An installed service must have one unambiguous operating-system identity.
	// Inheriting mixed real/effective IDs could run file operations with powers
	// that user.Current does not report.
	if os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return result, errors.New("Gadget 不支持 real/effective 身份不同的进程")
	}
	current, err := user.Current()
	if err != nil {
		return result, errors.New("无法读取当前系统用户")
	}
	target := current
	if name != "" {
		target, err = user.Lookup(name)
		if err != nil {
			return result, errors.New("run-as 用户不存在")
		}
	}
	uid, err := strconv.ParseUint(target.Uid, 10, 32)
	if err != nil {
		return result, errors.New("run-as UID 无效")
	}
	gid, err := strconv.ParseUint(target.Gid, 10, 32)
	if err != nil {
		return result, errors.New("run-as GID 无效")
	}
	result = commandAccount{Name: target.Username, Home: target.HomeDir, UID: uint32(uid), GID: uint32(gid), Switch: uint32(uid) != uint32(os.Geteuid()) || uint32(gid) != uint32(os.Getegid())}
	if dangerous && uid == 0 {
		return result, errors.New("启用命令或文件操作必须指定非 root 的 run-as 用户")
	}
	if result.Switch && os.Geteuid() != 0 {
		return result, errors.New("当前服务用户无法切换到指定 run-as 用户")
	}
	return result, nil
}
func (a commandAccount) environment() []string {
	return []string{"HOME=" + a.Home, "USER=" + a.Name, "LOGNAME=" + a.Name, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8"}
}
func commandShell(command string) (string, []string) { return "/bin/bash", []string{"-c", command} }
func startProcess(cmd *exec.Cmd, account commandAccount) (func(), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if account.Switch {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: account.UID, Gid: account.GID, Groups: []uint32{account.GID}}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }, nil
}
func noFollowNonblockFlags() int { return syscall.O_NOFOLLOW | syscall.O_NONBLOCK }
