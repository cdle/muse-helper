// Command and file-operation shapes follow Meta Platforms, Inc. and affiliates'
// muse-gadget-sdk (Apache-2.0). This implementation is independently written in Go.
package gadget

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"muse-helper/internal/model"
)

// Leave room for worst-case six-byte JSON escapes in both output streams.
const maxCommandOutput = 16 << 10
const fileWorkerTimeout = 30 * time.Second
const maxFileWorkerOutput = 256 << 10

// Executor executes only capabilities explicitly enabled by the owner.
// RunAs applies to both shell commands and file operations.
type Executor struct {
	cfg     model.GadgetConfig
	account commandAccount
	started time.Time
	files   sync.Mutex
	uploads map[string]pendingUpload
}

func NewExecutor(cfg model.GadgetConfig) (*Executor, error) {
	dangerous := cfg.AllowSystemRun || cfg.AllowFileRead || cfg.AllowFileWrite
	if dangerous {
		if !filepath.IsAbs(cfg.Root) {
			return nil, errors.New("Gadget 文件根目录必须是绝对路径")
		}
		root, err := openDirectory(cfg.Root)
		if err != nil {
			return nil, errors.New("Gadget 文件根目录不可访问")
		}
		root.Close()
	}
	acct, err := resolveAccount(cfg.RunAs, dangerous)
	if err != nil {
		return nil, err
	}
	cfg.AllowedCommands = append([]string(nil), cfg.AllowedCommands...)
	return &Executor{cfg: cfg, account: acct, started: time.Now()}, nil
}

func success(payload any) map[string]any    { return map[string]any{"ok": true, "payload": payload} }
func failure(message string) map[string]any { return map[string]any{"ok": false, "error": message} }

func (e *Executor) Specs() map[string]any {
	param := func(t, d string) any { return map[string]string{"type": t, "description": d} }
	spec := func(d string, req, opt map[string]any) any {
		return map[string]any{"description": d, "required": req, "optional": opt}
	}
	empty := map[string]any{}
	out := map[string]any{
		"device.guide":  spec("Device capabilities and owner-selected limits (Markdown).", empty, empty),
		"device.health": spec("Software version, platform and service uptime.", empty, empty),
	}
	if e.cfg.AllowFileRead {
		out["file.read"] = spec("Read a regular file within the configured root, up to 64 KiB per chunk.", map[string]any{"path": param("string", "Absolute path inside the configured root.")}, map[string]any{"offset": param("integer", "Byte offset, default 0."), "limit": param("integer", "Maximum 65536 bytes.")})
	}
	if e.cfg.AllowFileWrite {
		out["file.write"] = spec("Write sequential base64 chunks within the configured root and publish atomically on final=true.", map[string]any{"path": param("string", "Absolute destination inside configured root."), "data_b64": param("string", "Base64 bytes, maximum 65536 decoded bytes.")}, map[string]any{"offset": param("integer", "Byte offset, default 0."), "final": param("boolean", "Commit the final chunk."), "sha256": param("string", "SHA-256 of complete file."), "create_parents": param("boolean", "Create parent directories, default false."), "overwrite": param("boolean", "Replace an existing file, default true.")})
	}
	if e.cfg.AllowSystemRun {
		v := spec("Run an exact owner-allowed shell command in the configured root; each output stream is limited to 16 KiB.", map[string]any{"command": param("string", "Command must exactly match an owner-allowed entry.")}, map[string]any{"cwd": param("string", "Absolute working directory inside configured root."), "timeout_ms": param("integer", "Timeout, default 120000, maximum 600000.")}).(map[string]any)
		v["timeout_ms"] = 605000
		out["system.run"] = v
	}
	return out
}

func (e *Executor) Run(ctx context.Context, command string, params json.RawMessage, timeoutMS int) map[string]any {
	if ctx.Err() != nil {
		return failure("command cancelled")
	}
	var p map[string]json.RawMessage
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	d := json.NewDecoder(bytes.NewReader(params))
	if len(params) > 256<<10 || d.Decode(&p) != nil || p == nil || d.Decode(new(any)) != io.EOF {
		return failure("params must be an object")
	}
	switch command {
	case "device.guide":
		text := "# Gadget\n\nThis Go Home Link device exposes only capabilities enabled by its owner. File operations are confined to its configured root and regular files; chunks are at most 64 KiB, file writes at most 16 MiB. system.run requires explicit permission and an exact command allowlist. Commands run as the configured OS account. No voice, video, chat, Bluetooth or arbitrary commands are provided.\n"
		return success(map[string]any{"format": "markdown", "guide": text})
	case "device.health":
		return success(map[string]any{"version": "phase3-go", "platform": runtime.GOOS, "arch": runtime.GOARCH, "uptime_seconds": int64(time.Since(e.started).Seconds()), "run_as": e.account.Name})
	case "system.run":
		if !e.cfg.AllowSystemRun {
			return failure("system.run is disabled")
		}
		return e.systemRun(ctx, p, timeoutMS)
	case "file.read", "file.write":
		if command == "file.read" && !e.cfg.AllowFileRead || command == "file.write" && !e.cfg.AllowFileWrite {
			return failure("file operation is disabled")
		}
		e.files.Lock()
		defer e.files.Unlock()
		if ctx.Err() != nil {
			return failure("command cancelled")
		}
		return e.fileOperation(ctx, fileRequest{Root: e.cfg.Root, Operation: command, Params: params}, p)
	default:
		return failure("unsupported command")
	}
}

func rawString(p map[string]json.RawMessage, key string) (string, bool) {
	var s string
	b, ok := p[key]
	if !ok || json.Unmarshal(b, &s) != nil || string(b) == "null" {
		return "", false
	}
	return s, true
}
func rawInt(p map[string]json.RawMessage, key string, def int64) (int64, bool) {
	b, ok := p[key]
	if !ok {
		return def, true
	}
	var n int64
	err := json.Unmarshal(b, &n)
	return n, err == nil && string(b) != "null"
}
func rawBool(p map[string]json.RawMessage, key string, def bool) (bool, bool) {
	b, ok := p[key]
	if !ok {
		return def, true
	}
	var v bool
	err := json.Unmarshal(b, &v)
	return v, err == nil && string(b) != "null"
}

func (e *Executor) systemRun(ctx context.Context, p map[string]json.RawMessage, timeoutMS int) map[string]any {
	command, ok := rawString(p, "command")
	if !ok || command == "" || len(command) > 8192 || strings.ContainsRune(command, '\x00') {
		return failure("command must be a non-empty string")
	}
	allowed := false
	for _, v := range e.cfg.AllowedCommands {
		if v == command {
			allowed = true
			break
		}
	}
	if !allowed {
		return failure("command is not in the exact allowlist")
	}
	cwd := e.cfg.Root
	if _, exists := p["cwd"]; exists {
		cwd, ok = rawString(p, "cwd")
		if !ok {
			return failure("cwd must be a string")
		}
	}
	if _, err := rootRelative(e.cfg.Root, cwd); err != nil {
		return failure("cwd is outside the configured root")
	}
	resolved, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return failure("cwd is unavailable")
	}
	resolvedRoot, err := filepath.EvalSymlinks(e.cfg.Root)
	if err != nil {
		return failure("cwd is unavailable")
	}
	if _, err = rootRelative(resolvedRoot, resolved); err != nil {
		return failure("cwd is outside the configured root")
	}
	limit := int64(timeoutMS)
	if limit <= 0 {
		limit = 120000
	}
	limit, ok = rawInt(p, "timeout_ms", limit)
	if !ok || limit <= 0 {
		return failure("invalid timeout_ms")
	}
	if limit > 600000 {
		limit = 600000
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(limit)*time.Millisecond)
	defer cancel()
	shell, args := commandShell(command)
	cmd := exec.CommandContext(ctx, shell, args...)
	cmd.Dir = resolved
	cmd.Env = e.account.environment()
	out, errOut := &clippedBuffer{limit: maxCommandOutput}, &clippedBuffer{limit: maxCommandOutput}
	cmd.Stdout = out
	cmd.Stderr = errOut
	cmd.WaitDelay = time.Second
	started := time.Now()
	finish, err := startProcess(cmd, e.account)
	if err != nil {
		return failure("could not start command as run-as account")
	}
	err = cmd.Wait()
	finish()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else {
			code = -1
		}
	}
	return success(map[string]any{"stdout": out.String(), "stderr": errOut.String(), "exit_code": code, "timed_out": ctx.Err() == context.DeadlineExceeded, "truncated": out.cut || errOut.cut, "duration_ms": time.Since(started).Milliseconds()})
}

type clippedBuffer struct {
	buf   bytes.Buffer
	limit int
	cut   bool
}

func (b *clippedBuffer) Write(v []byte) (int, error) {
	n := len(v)
	remaining := b.limit - b.buf.Len()
	if len(v) > remaining {
		v = v[:max(0, remaining)]
		b.cut = true
	}
	b.buf.Write(v)
	return n, nil
}
func (b *clippedBuffer) String() string { return strings.ToValidUTF8(b.buf.String(), "\ufffd") }

type fileRequest struct {
	Root      string          `json:"root"`
	Operation string          `json:"operation"`
	Params    json.RawMessage `json:"params"`
	Partial   string          `json:"partial,omitempty"`
}

// RunChild serves one request after the operating system has dropped identity.
// It receives no pairing data, tokens, service environment or private keys.
func RunChild(in io.Reader, out io.Writer) error {
	var req fileRequest
	encoded, err := io.ReadAll(io.LimitReader(in, (256<<10)+1))
	if err != nil || len(encoded) > 256<<10 {
		return errors.New("invalid file operation request")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return errors.New("invalid file operation request")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid file operation request")
	}
	return json.NewEncoder(out).Encode(runFileOperation(req))
}

func (e *Executor) fileChild(ctx context.Context, request fileRequest) map[string]any {
	if ctx.Err() != nil {
		return failure("file operation cancelled")
	}
	ctx, cancel := context.WithTimeout(ctx, fileWorkerTimeout)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		return failure("file worker is unavailable")
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > 256<<10 {
		return failure("invalid file operation")
	}
	cmd := exec.CommandContext(ctx, executable, "gadget-exec")
	cmd.Stdin = bytes.NewReader(encoded)
	cmd.Env = e.account.environment()
	// Root is absolute in the request. Avoid chdir into a possibly stalled
	// filesystem before Start has installed its context cancellation watcher.
	out := &clippedBuffer{limit: maxFileWorkerOutput}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	finish, err := startProcess(cmd, e.account)
	if err != nil {
		return failure("file worker failed as run-as account")
	}
	err = cmd.Wait()
	finish()
	if ctx.Err() == context.DeadlineExceeded {
		return failure("file operation timed out")
	}
	if ctx.Err() != nil {
		return failure("file operation cancelled")
	}
	if err != nil || out.cut {
		return failure("file worker failed as run-as account")
	}
	var result map[string]any
	if json.Unmarshal(out.buf.Bytes(), &result) != nil {
		return failure("invalid file worker result")
	}
	return result
}

const maxPendingUploads = 32
const uploadLifetime = 15 * time.Minute

type pendingUpload struct {
	Partial string
	Offset  int64
	Updated time.Time
}

// Close discards only this executor's random partial files, using its run-as
// identity. The caller must first cancel and join in-flight command workers.
func (e *Executor) Close() {
	e.files.Lock()
	defer e.files.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for path, upload := range e.uploads {
		e.discardUpload(ctx, path, upload)
	}
	e.uploads = nil
}

func (e *Executor) executeFile(ctx context.Context, request fileRequest) map[string]any {
	// Even same-identity filesystem calls can block on a remote filesystem.
	// A disposable worker bounds their lifetime without blocking this service.
	return e.fileChild(ctx, request)
}

func (e *Executor) discardUpload(ctx context.Context, path string, upload pendingUpload) {
	params, _ := json.Marshal(map[string]any{"path": path})
	e.executeFile(ctx, fileRequest{Root: e.cfg.Root, Operation: "file.discard", Params: params, Partial: upload.Partial})
}

// fileOperation is called under files. An offset alone never authorizes opening
// an on-disk partial: the upload must have been created by this executor.
func (e *Executor) fileOperation(ctx context.Context, request fileRequest, params map[string]json.RawMessage) map[string]any {
	if request.Operation != "file.write" {
		return e.executeFile(ctx, request)
	}
	path, valid := rawString(params, "path")
	if !valid {
		return failure("path must be an absolute string")
	}
	if rel, err := rootRelative(e.cfg.Root, path); err != nil || rel == "." {
		return failure("path is outside configured root or is not a file")
	}
	path = filepath.Clean(path)
	offset, valid := rawInt(params, "offset", 0)
	if !valid || offset < 0 || offset > maxWriteSize {
		return failure("invalid write offset")
	}
	for name, upload := range e.uploads {
		if time.Since(upload.Updated) > uploadLifetime {
			e.discardUpload(ctx, name, upload)
			delete(e.uploads, name)
		}
	}
	upload, tracked := e.uploads[path]
	if offset == 0 {
		if tracked {
			e.discardUpload(ctx, path, upload)
			delete(e.uploads, path)
		}
		if len(e.uploads) >= maxPendingUploads {
			return failure("too many unfinished uploads; finish an existing upload first")
		}
		var nonce [16]byte
		if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
			return failure("could not create upload")
		}
		upload = pendingUpload{Partial: ".musegadget-" + hex.EncodeToString(nonce[:]) + ".partial"}
	} else if !tracked || upload.Offset != offset {
		return failure("write offset does not match an active upload; start at offset 0")
	}
	request.Partial = upload.Partial
	result := e.executeFile(ctx, request)
	if result["ok"] != true {
		// The operation itself cleans up a partial it successfully created. A
		// failed exclusive create never authorizes unlinking an existing entry.
		if offset > 0 {
			e.discardUpload(ctx, path, upload)
		}
		delete(e.uploads, path)
		return result
	}
	body, ok := result["payload"].(map[string]any)
	if !ok {
		e.discardUpload(ctx, path, upload)
		delete(e.uploads, path)
		return failure("invalid file operation result")
	}
	if body["complete"] == true {
		delete(e.uploads, path)
		return result
	}
	var received int64
	switch v := body["received"].(type) {
	case int64:
		received = v
	case float64:
		received = int64(v)
	default:
		e.discardUpload(ctx, path, upload)
		delete(e.uploads, path)
		return failure("invalid file operation result")
	}
	if received < offset || received > maxWriteSize {
		e.discardUpload(ctx, path, upload)
		delete(e.uploads, path)
		return failure("invalid upload size")
	}
	upload.Offset, upload.Updated = received, time.Now()
	if e.uploads == nil {
		e.uploads = map[string]pendingUpload{}
	}
	e.uploads[path] = upload
	return result
}
