//go:build !unix

package fsutil

func nonblockReadFlag() int { return 0 }
