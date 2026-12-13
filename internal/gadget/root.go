package gadget

import (
	"errors"
	"os"
)

func openDirectory(name string) (*os.Root, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("directory required")
	}
	return os.OpenRoot(directoryOnlyPath(name))
}

func openDirectoryInRoot(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("directory required")
	}
	return root.OpenRoot(directoryOnlyPath(name))
}

func directoryOnlyPath(name string) string {
	// Keep the final dot: filepath.Join would remove it. On Unix the requested
	// entry must then be traversed as a directory, so a FIFO substituted after
	// Stat cannot block OpenRoot. Root.OpenRoot retains its containment checks.
	return name + string(os.PathSeparator) + "."
}
