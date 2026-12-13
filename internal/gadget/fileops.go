// File-operation protocol shapes follow Meta Platforms, Inc. and affiliates'
// muse-gadget-sdk (Apache-2.0). This implementation is independently written in Go.
package gadget

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxFileChunk = 64 << 10
const maxWriteSize = 16 << 20

func rootRelative(root, name string) (string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(name) || strings.ContainsRune(name, '\x00') {
		return "", errors.New("absolute path required")
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(name))
	if err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("path outside root")
	}
	return rel, nil
}

func runFileOperation(request fileRequest) map[string]any {
	if len(request.Params) > 256<<10 {
		return failure("invalid file params")
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(request.Params, &params) != nil || params == nil {
		return failure("invalid file params")
	}
	path, ok := rawString(params, "path")
	if !ok || len(path) > 4096 {
		return failure("path must be an absolute string")
	}
	relative, err := rootRelative(request.Root, path)
	if err != nil || relative == "." {
		return failure("path is outside configured root or is not a file")
	}
	root, err := openDirectory(request.Root)
	if err != nil {
		return failure("configured root is unavailable")
	}
	defer root.Close()
	switch request.Operation {
	case "file.read":
		return readFile(root, relative, path, params)
	case "file.write":
		if !validPartialName(request.Partial) {
			return failure("upload is not active; start at offset 0")
		}
		return writeFile(root, relative, path, request.Partial, params)
	case "file.discard":
		if !validPartialName(request.Partial) {
			return failure("invalid upload")
		}
		parent, _ := filepath.Split(relative)
		name := filepath.Join(parent, request.Partial)
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			return success(nil)
		}
		if err != nil || info.IsDir() {
			return failure("could not discard upload")
		}
		if root.Remove(name) != nil {
			return failure("could not discard upload")
		}
		return success(nil)
	default:
		return failure("unsupported file operation")
	}
}

func openRegular(root *os.Root, path string, flags int, perm os.FileMode) (*os.File, error) {
	// OpenRoot enforces containment even when a component changes concurrently.
	// O_NONBLOCK prevents a FIFO/device from blocking before the regular-file check.
	f, err := root.OpenFile(path, flags|noFollowNonblockFlags(), perm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("regular file required")
	}
	return f, nil
}

func readFile(root *os.Root, relative, path string, p map[string]json.RawMessage) map[string]any {
	offset, ok := rawInt(p, "offset", 0)
	if !ok || offset < 0 {
		return failure("offset must be a non-negative integer")
	}
	limit, ok := rawInt(p, "limit", maxFileChunk)
	if !ok || limit <= 0 {
		return failure("limit must be a positive integer")
	}
	if limit > maxFileChunk {
		limit = maxFileChunk
	}
	f, err := openRegular(root, relative, os.O_RDONLY, 0)
	if err != nil {
		return failure("file read denied or file is unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return failure("file read failed")
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		return failure("file seek failed")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return failure("file read failed")
	}
	eof := int64(len(data)) <= limit
	if !eof {
		data = data[:limit]
	}
	return success(map[string]any{"path": path, "size": info.Size(), "offset": offset, "next_offset": offset + int64(len(data)), "eof": eof, "data_b64": base64.StdEncoding.EncodeToString(data)})
}

func writeFile(root *os.Root, relative, path, partial string, p map[string]json.RawMessage) map[string]any {
	offset, ok := rawInt(p, "offset", 0)
	if !ok || offset < 0 || offset > maxWriteSize {
		return failure("invalid write offset")
	}
	encoded, ok := rawString(p, "data_b64")
	if !ok || len(encoded) > base64.StdEncoding.EncodedLen(maxFileChunk) {
		return failure("invalid base64 chunk")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) > maxFileChunk {
		return failure("invalid base64 chunk")
	}
	if offset+int64(len(data)) > maxWriteSize {
		return failure("file exceeds 16 MiB write limit")
	}
	final, ok := rawBool(p, "final", false)
	if !ok {
		return failure("final must be boolean")
	}
	parents, ok := rawBool(p, "create_parents", false)
	if !ok {
		return failure("create_parents must be boolean")
	}
	overwrite, ok := rawBool(p, "overwrite", true)
	if !ok {
		return failure("overwrite must be boolean")
	}
	digest := ""
	if _, exists := p["sha256"]; exists {
		digest, ok = rawString(p, "sha256")
		if !ok {
			return failure("sha256 must be a string")
		}
		digest = strings.ToLower(digest)
		if digest != "" {
			decoded, err := hex.DecodeString(digest)
			if err != nil || len(decoded) != sha256.Size {
				return failure("sha256 must contain 64 hex characters")
			}
		}
	}
	parent, base := filepath.Split(relative)
	if parents && offset == 0 && parent != "" {
		if err := root.MkdirAll(parent, 0700); err != nil {
			return failure("could not create parent directories")
		}
	}
	parentRoot, err := openDirectoryInRoot(root, parentOrDot(parent))
	if err != nil {
		return failure("destination directory is unavailable")
	}
	defer parentRoot.Close()
	if partial == base {
		return failure("invalid upload destination")
	}
	flags := os.O_RDWR
	if offset == 0 {
		// Every upload gets a fresh unpredictable name. Never unlink or truncate
		// an existing directory entry while starting a new upload.
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := openRegular(parentRoot, partial, flags, 0600)
	if err != nil {
		return failure("write is unavailable; start at offset 0")
	}
	keepPartial := false
	defer func() {
		if !keepPartial {
			_ = parentRoot.Remove(partial)
		}
	}()
	info, err := f.Stat()
	if err != nil || info.Size() != offset {
		f.Close()
		return failure("write offset does not match partial file")
	}
	if offset == 0 {
		if err = f.Chmod(0600); err != nil {
			f.Close()
			return failure("could not protect partial file")
		}
	}
	if _, err = f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return failure("write seek failed")
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return failure("file write failed")
	}
	written := offset + int64(len(data))
	if !final {
		if f.Close() != nil {
			return failure("file write failed")
		}
		keepPartial = true
		return success(map[string]any{"path": path, "received": written, "complete": false})
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return failure("file write failed")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return failure("file seek failed")
	}
	hash := sha256.New()
	copied, err := io.Copy(hash, io.LimitReader(f, maxWriteSize+1))
	info, statErr := f.Stat()
	entry, entryErr := parentRoot.Lstat(partial)
	closeErr := f.Close()
	if err != nil || closeErr != nil || statErr != nil || entryErr != nil || !os.SameFile(info, entry) || copied != written || info.Size() != written {
		return failure("partial file changed during write")
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if digest != "" && digest != actual {
		parentRoot.Remove(partial)
		return failure("sha256 mismatch; write discarded")
	}
	if overwrite {
		if err = parentRoot.Rename(partial, base); err != nil {
			return failure("could not publish completed file")
		}
	} else {
		// link is atomic and refuses even a dangling existing symlink. Filesystems
		// without hard links fail closed rather than racing a check and rename.
		if err = parentRoot.Link(partial, base); err != nil {
			return failure("destination exists or atomic no-overwrite is unsupported")
		}
		if err = parentRoot.Remove(partial); err != nil {
			return failure("file published but partial cleanup failed")
		}
	}
	return success(map[string]any{"path": path, "size": written, "sha256": actual, "complete": true})
}

func parentOrDot(p string) string {
	if p == "" {
		return "."
	}
	return p
}

func validPartialName(name string) bool {
	if !strings.HasPrefix(name, ".musegadget-") || !strings.HasSuffix(name, ".partial") || len(name) != len(".musegadget-")+32+len(".partial") {
		return false
	}
	nonce := name[len(".musegadget-") : len(name)-len(".partial")]
	decoded, err := hex.DecodeString(nonce)
	return err == nil && len(decoded) == 16
}
