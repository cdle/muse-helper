package mcp

import (
	"bufio"
	"errors"
	"io"
)

func newLineReader(r io.Reader) func() ([]byte, error) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 1<<20)
	return func() ([]byte, error) {
		if s.Scan() {
			return append([]byte(nil), s.Bytes()...), nil
		}
		if s.Err() != nil {
			return nil, errors.New("stdio 行过长或读取失败")
		}
		return nil, io.EOF
	}
}
