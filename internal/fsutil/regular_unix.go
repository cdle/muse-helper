//go:build unix

package fsutil

import "syscall"

func nonblockReadFlag() int { return syscall.O_NONBLOCK }
