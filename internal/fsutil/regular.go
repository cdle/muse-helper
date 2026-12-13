// Package fsutil validates filesystem inputs before opening them.
package fsutil

import (
	"errors"
	"os"
)

// OpenRegular opens a regular file for reading. Symlinks to regular files are
// allowed; callers handling private material must enforce their own link policy.
func OpenRegular(name string) (*os.File, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("regular file required")
	}
	return openRegular(name)
}

func openRegular(name string) (*os.File, error) {
	// The entry can change after Stat. On Unix, O_NONBLOCK keeps a replacement
	// FIFO from hanging open, and the descriptor check rejects it before reading.
	f, err := os.OpenFile(name, os.O_RDONLY|nonblockReadFlag(), 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("regular file required")
	}
	return f, nil
}
