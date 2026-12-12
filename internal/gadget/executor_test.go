package gadget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"muse-helper/internal/model"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "gadget-exec" {
		encoded, err := io.ReadAll(io.LimitReader(os.Stdin, (256<<10)+1))
		if err != nil {
			os.Exit(1)
		}
		if !testFileWorker(encoded) {
			if err := RunChild(bytes.NewReader(encoded), os.Stdout); err != nil {
				os.Exit(1)
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// testFileWorker exists only in the test executable. It makes otherwise
// uninterruptible-looking IO deterministic without depending on a mounted NAS
// failing during a test. Production gadget-exec always calls RunChild directly.
func testFileWorker(encoded []byte) bool {
	var req fileRequest
	if json.Unmarshal(encoded, &req) != nil {
		return false
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(req.Params, &params) != nil {
		return false
	}
	mode, _ := rawString(params, "__gadget_test_file_worker")
	switch mode {
	case "identity":
		if err := json.NewEncoder(os.Stdout).Encode(success(map[string]any{"worker_pid": os.Getpid(), "complete": true})); err != nil {
			os.Exit(1)
		}
	case "block":
		if err := os.WriteFile(filepath.Join(req.Root, "worker-started"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			os.Exit(1)
		}
		for {
			time.Sleep(time.Hour)
		}
	case "oversize":
		// A valid success response would be accepted if stdout were unbounded.
		if err := json.NewEncoder(os.Stdout).Encode(success(map[string]any{"data": strings.Repeat("x", maxFileWorkerOutput)})); err != nil {
			os.Exit(1)
		}
	case "spawn-and-wait", "spawn-and-exit":
		executable, err := os.Executable()
		if err != nil {
			os.Exit(1)
		}
		req.Params, _ = json.Marshal(map[string]any{"__gadget_test_file_worker": "block"})
		childInput, _ := json.Marshal(req)
		child := exec.Command(executable, "gadget-exec")
		child.Stdin = bytes.NewReader(childInput)
		child.Dir = req.Root
		if child.Start() != nil {
			os.Exit(1)
		}
		if mode == "spawn-and-wait" {
			_ = child.Wait()
		} else if _, err := waitTestWorkerPID(req.Root, make(chan struct{})); err != nil {
			_ = child.Process.Kill()
			_ = child.Wait()
			os.Exit(1)
		}
	default:
		return false
	}
	return true
}

func fileTestExecutor(t *testing.T, root string) *Executor {
	t.Helper()
	account, err := resolveAccount("", false)
	if err != nil {
		t.Fatal(err)
	}
	if account.Switch {
		t.Fatal("file worker test requires the current system identity")
	}
	executor := &Executor{cfg: model.GadgetConfig{Root: root, AllowFileRead: true, AllowFileWrite: true}, account: account}
	t.Cleanup(executor.Close)
	return executor
}

func runFile(t *testing.T, executor *Executor, operation string, params map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return executor.Run(context.Background(), operation, data, 0)
}
func payload(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	if result["ok"] != true {
		t.Fatalf("command failed: %v", result)
	}
	p, ok := result["payload"].(map[string]any)
	if !ok {
		t.Fatal("payload type")
	}
	return p
}
func TestFileChunksAtomicAndConfinement(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	destination := filepath.Join(dir, "nested", "sample.txt")
	first := []byte("first ")
	last := []byte("second")
	params := map[string]any{"path": destination, "data_b64": base64.StdEncoding.EncodeToString(first), "create_parents": true}
	p := payload(t, runFile(t, executor, "file.write", params))
	if p["received"] != float64(len(first)) || p["complete"] != false {
		t.Fatal("first chunk")
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("uncommitted file is visible")
	}
	wrong := map[string]any{"path": destination, "data_b64": base64.StdEncoding.EncodeToString(last), "offset": 1, "final": true}
	if runFile(t, executor, "file.write", wrong)["ok"] != false {
		t.Fatal("wrong offset accepted")
	}
	digest := sha256.Sum256(append(append([]byte(nil), first...), last...))
	wrong["offset"] = len(first)
	wrong["sha256"] = hex.EncodeToString(digest[:])
	p = payload(t, runFile(t, executor, "file.write", wrong))
	if p["complete"] != true || p["sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatal("final chunk")
	}
	p = payload(t, runFile(t, executor, "file.read", map[string]any{"path": destination, "limit": 6}))
	if p["data_b64"] != base64.StdEncoding.EncodeToString(first) || p["eof"] != false {
		t.Fatal("read first chunk")
	}
	p = payload(t, runFile(t, executor, "file.read", map[string]any{"path": destination, "offset": 6}))
	if p["data_b64"] != base64.StdEncoding.EncodeToString(last) || p["eof"] != true {
		t.Fatal("read last chunk")
	}
	if runFile(t, executor, "file.read", map[string]any{"path": filepath.Join(dir, "..", "outside")})["ok"] != false {
		t.Fatal("path escape accepted")
	}
	if runFile(t, executor, "file.read", map[string]any{"path": destination, "offset": nil})["ok"] != false {
		t.Fatal("null offset accepted")
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err == nil {
		if runFile(t, executor, "file.write", map[string]any{"path": filepath.Join(dir, "escape", "bad"), "data_b64": "", "final": true})["ok"] != false {
			t.Fatal("symlink escape accepted")
		}
	}
}
func TestFileHashNoOverwriteAndPartialSymlink(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	destination := filepath.Join(dir, "result")
	if err := os.WriteFile(destination, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"path": destination, "data_b64": base64.StdEncoding.EncodeToString([]byte("replacement")), "final": true, "overwrite": false}
	if runFile(t, executor, "file.write", params)["ok"] != false {
		t.Fatal("overwrite=false replaced file")
	}
	contents, err := os.ReadFile(destination)
	if err != nil || string(contents) != "original" {
		t.Fatal("original file changed")
	}
	params["overwrite"] = true
	params["sha256"] = strings.Repeat("0", 64)
	if runFile(t, executor, "file.write", params)["ok"] != false {
		t.Fatal("bad checksum accepted")
	}
	contents, _ = os.ReadFile(destination)
	if string(contents) != "original" {
		t.Fatal("hash mismatch changed original")
	}
	partials, err := filepath.Glob(filepath.Join(dir, ".musegadget-*.partial"))
	if err != nil || len(partials) != 0 {
		t.Fatal("hash mismatch retained partial")
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("safe"), 0600); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(dir, ".result.musegadget-partial")
	if err := os.Link(victim, partial); err == nil {
		delete(params, "sha256")
		payload(t, runFile(t, executor, "file.write", params))
		contents, _ = os.ReadFile(victim)
		if string(contents) != "safe" {
			t.Fatal("unrelated legacy partial hard link changed another file")
		}
	}
}
func TestExecutorDefaultAndExactCommandPolicy(t *testing.T) {
	executor, err := NewExecutor(model.GadgetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(executor.Specs()) != 2 {
		t.Fatal("dangerous capability advertised by default")
	}
	for _, name := range []string{"system.run", "file.read", "file.write", "unknown"} {
		if executor.Run(context.Background(), name, json.RawMessage(`{}`), 0)["ok"] != false {
			t.Fatal("disabled operation accepted")
		}
	}
	payload(t, executor.Run(context.Background(), "device.guide", json.RawMessage(`{}`), 0))
	if executor.Run(context.Background(), "device.health", json.RawMessage(`{} {}`), 0)["ok"] != false {
		t.Fatal("trailing JSON accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if executor.Run(ctx, "device.health", json.RawMessage(`{}`), 0)["ok"] != false {
		t.Fatal("cancelled command ran")
	}
}

func TestExecutorSystemRunLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix shell and process group checks; Windows native behavior awaits acceptance")
	}
	acct, err := resolveAccount("", false)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewExecutor(model.GadgetConfig{Root: t.TempDir(), AllowSystemRun: true, AllowedCommands: []string{"echo test-identity", "sleep 30", "env"}})
	if err != nil {
		if strings.Contains(err.Error(), "root") {
			t.Skip("dangerous capabilities deliberately refuse root")
		}
		t.Fatal(err)
	}
	if executor.account.Name != acct.Name {
		t.Fatal("wrong run-as")
	}
	p := payload(t, executor.Run(context.Background(), "system.run", json.RawMessage(`{"command":"echo test-identity"}`), 0))
	if p["stdout"] != "test-identity\n" || p["exit_code"] != 0 {
		t.Fatal("echo result")
	}
	if executor.Run(context.Background(), "system.run", json.RawMessage(`{"command":"echo test-identity; id"}`), 0)["ok"] != false {
		t.Fatal("allowlist injection accepted")
	}
	if executor.Run(context.Background(), "system.run", json.RawMessage(`{"command":null}`), 0)["ok"] != false {
		t.Fatal("null command accepted")
	}
	started := time.Now()
	p = payload(t, executor.Run(context.Background(), "system.run", json.RawMessage(`{"command":"sleep 30","timeout_ms":20}`), 0))
	if p["timed_out"] != true || time.Since(started) > 5*time.Second {
		t.Fatal("timeout did not terminate process")
	}
	t.Setenv("GADGET_SENSITIVE_TEST_ENV", "must-not-reach-command")
	p = payload(t, executor.Run(context.Background(), "system.run", json.RawMessage(`{"command":"env"}`), 0))
	if strings.Contains(p["stdout"].(string), "GADGET_SENSITIVE_TEST_ENV") {
		t.Fatal("service environment leaked")
	}
}

func TestCommandOutputFitsControlMessage(t *testing.T) {
	out, errOut := &clippedBuffer{limit: maxCommandOutput}, &clippedBuffer{limit: maxCommandOutput}
	input := make([]byte, 200000)
	out.Write(input)
	errOut.Write(input)
	if !out.cut || !errOut.cut || out.buf.Len() != maxCommandOutput || errOut.buf.Len() != maxCommandOutput {
		t.Fatal("command output was not bounded to the maximum per-stream length")
	}
	encoded, err := json.Marshal(map[string]any{"type": "req", "id": strings.Repeat("a", 100), "method": "link.result", "params": success(map[string]any{"stdout": out.String(), "stderr": errOut.String(), "exit_code": 0, "timed_out": false})})
	if err != nil || len(encoded)+4 > 256<<10 {
		t.Fatal("worst-case escaped output exceeds Home Link control message limit")
	}
}

func TestFileContinuationRequiresTrackedUpload(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("safe"), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, ".destination.musegadget-partial")
	if err := os.Link(victim, legacy); err != nil {
		// SMB may not support hard links. A forged regular partial still checks
		// that neither its existing contents nor the victim can be changed.
		if err := os.WriteFile(legacy, []byte("safe"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result := runFile(t, executor, "file.write", map[string]any{"path": filepath.Join(dir, "destination"), "data_b64": base64.StdEncoding.EncodeToString([]byte("bad")), "offset": 4, "final": true})
	if result["ok"] != false {
		t.Fatal("forged upload continuation accepted")
	}
	contents, err := os.ReadFile(victim)
	if err != nil || string(contents) != "safe" {
		t.Fatal("forged continuation changed unrelated file")
	}
	result = runFile(t, executor, "file.write", map[string]any{"path": filepath.Join(dir, "destination"), "data_b64": base64.StdEncoding.EncodeToString([]byte("first"))})
	payload(t, result)
	partials, err := filepath.Glob(filepath.Join(dir, ".musegadget-*.partial"))
	if err != nil || len(partials) != 1 {
		t.Fatal("missing private partial")
	}
	// The documented executor lifecycle discards its own unfinished upload.
	executor.Close()
	if _, err = os.Stat(partials[0]); !os.IsNotExist(err) {
		t.Fatal("executor close retained partial")
	}
	contents, _ = os.ReadFile(legacy)
	if string(contents) != "safe" {
		t.Fatal("cleanup changed unrelated legacy partial")
	}
}

func TestFileChildRoundTripAndMalformedInput(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	path := filepath.Join(dir, "child-file")
	params, _ := json.Marshal(map[string]any{"path": path, "data_b64": base64.StdEncoding.EncodeToString([]byte("child-test")), "final": true})
	result := executor.fileChild(context.Background(), fileRequest{Root: dir, Operation: "file.write", Params: params, Partial: ".musegadget-00112233445566778899aabbccddeeff.partial"})
	if result["ok"] != true {
		t.Fatalf("child dispatch failed: %v", result)
	}
	params, _ = json.Marshal(map[string]any{"path": path})
	result = executor.fileChild(context.Background(), fileRequest{Root: dir, Operation: "file.read", Params: params})
	if result["ok"] != true {
		t.Fatalf("child read failed: %v", result)
	}
	body := result["payload"].(map[string]any)
	if body["data_b64"] != base64.StdEncoding.EncodeToString([]byte("child-test")) {
		t.Fatal("child data mismatch")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if executor.fileChild(ctx, fileRequest{Root: dir, Operation: "file.read", Params: params})["ok"] != false {
		t.Fatal("cancelled child accepted")
	}
	for _, data := range []string{`{}`, `{} {}`, `[]`, strings.Repeat("x", 300000)} {
		var output bytes.Buffer
		if err := RunChild(strings.NewReader(data), &output); err == nil && output.Len() == 0 {
			t.Fatal("missing error or structured result")
		}
	}
	encoded, _ := json.Marshal(fileRequest{Root: dir, Operation: "file.read", Params: params})
	var output bytes.Buffer
	if err := RunChild(bytes.NewReader(encoded), &output); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, &output); err != nil {
		t.Fatal(err)
	}
}

func TestFileChildInputBudgetAndUploadExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	params, _ := json.Marshal(map[string]any{"path": path})
	encoded, _ := json.Marshal(fileRequest{Root: dir, Operation: "file.read", Params: params})
	// A complete valid prefix must not hide a second value beyond the read cap.
	oversize := append(append([]byte(nil), encoded...), bytes.Repeat([]byte(" "), (256<<10)-len(encoded))...)
	oversize = append(oversize, []byte("{}")...)
	if err := RunChild(bytes.NewReader(oversize), io.Discard); err == nil {
		t.Fatal("oversize child request accepted")
	}
	if err := RunChild(strings.NewReader(`{"root":"/","operation":"file.read","unknown":true}`), io.Discard); err == nil {
		t.Fatal("unknown internal child field accepted")
	}
	executor := fileTestExecutor(t, dir)
	first := map[string]any{"path": path, "data_b64": base64.StdEncoding.EncodeToString([]byte("partial"))}
	payload(t, runFile(t, executor, "file.write", first))
	upload := executor.uploads[path]
	partial := filepath.Join(dir, upload.Partial)
	upload.Updated = time.Now().Add(-2 * uploadLifetime)
	executor.uploads[path] = upload
	payload(t, runFile(t, executor, "file.write", map[string]any{"path": filepath.Join(dir, "other"), "data_b64": "", "final": true}))
	if _, exists := executor.uploads[path]; exists {
		t.Fatal("expired upload remains active")
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("expired upload retained partial file")
	}
	if runFile(t, executor, "file.write", map[string]any{"path": path, "data_b64": "", "offset": 7, "final": true})["ok"] != false {
		t.Fatal("expired upload continuation accepted")
	}
}

func TestFileCurrentIdentityAlwaysUsesWorker(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	path := filepath.Join(dir, "sample")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]any{"path": path, "data_b64": "", "final": true, "__gadget_test_file_worker": "identity"})
	for _, operation := range []string{"file.read", "file.write"} {
		body := payload(t, executor.Run(context.Background(), operation, params, 0))
		workerPID, ok := body["worker_pid"].(float64)
		if !ok || workerPID <= 0 || workerPID == float64(os.Getpid()) {
			t.Fatalf("%s did not execute in a separate current-identity worker: %v", operation, body)
		}
	}
	// Direct callers, including upload cleanup, must refuse an already canceled
	// context before starting the executable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	params, _ = json.Marshal(map[string]any{"path": path, "__gadget_test_file_worker": "block"})
	result := executor.fileChild(ctx, fileRequest{Root: dir, Operation: "file.read", Params: params})
	if result["ok"] != false || result["error"] != "file operation cancelled" {
		t.Fatalf("already canceled file worker did not fail immediately: %v", result)
	}
	if _, err := os.Stat(filepath.Join(dir, "worker-started")); !os.IsNotExist(err) {
		t.Fatal("already canceled request started a worker")
	}
}

func TestFileCurrentIdentityWorkerCancellation(t *testing.T) {
	for _, operation := range []string{"file.read", "file.write"} {
		t.Run(operation, func(t *testing.T) {
			dir := t.TempDir()
			executor := fileTestExecutor(t, dir)
			path := filepath.Join(dir, "sample")
			if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
				t.Fatal(err)
			}
			params, _ := json.Marshal(map[string]any{"path": path, "data_b64": "", "final": true, "__gadget_test_file_worker": "block"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var result map[string]any
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				result = executor.Run(ctx, operation, params, 0)
			}()
			pid, err := waitTestWorkerPID(dir, finished)
			// Always stop and join the worker before Executor.Close can take the
			// file mutex, including when an assertion below fails.
			t.Cleanup(func() {
				cancel()
				select {
				case <-finished:
					return
				default:
				}
				if pid > 0 && !processTerminated(pid) {
					if process, findErr := os.FindProcess(pid); findErr == nil {
						_ = process.Kill()
						_ = process.Release()
					}
				}
				<-finished
			})
			if err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("canceling a same-identity file request did not stop its worker")
			}
			if result["ok"] != false || result["error"] != "file operation cancelled" {
				t.Fatalf("canceled file worker returned a result: %v", result)
			}
			if !processTerminated(pid) {
				t.Fatal("file worker remained alive after its canceled request returned")
			}
		})
	}
}

func waitTestWorkerPID(root string, finished <-chan struct{}) (int, error) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(filepath.Join(root, "worker-started"))
		if err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err == nil && pid > 0 {
				return pid, nil
			}
		}
		select {
		case <-finished:
			return 0, errors.New("file operation returned without starting its worker")
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, errors.New("file worker did not publish its PID")
}

func TestFileWorkerInheritsEarlierDeadline(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	path := filepath.Join(dir, "sample")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]any{"path": path, "__gadget_test_file_worker": "block"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := time.Now()
	result := executor.Run(ctx, "file.read", params, 0)
	if result["ok"] != false || result["error"] != "file operation timed out" || time.Since(started) > 5*time.Second {
		t.Fatalf("file worker did not respect the earlier caller deadline: %v", result)
	}
	data, err := os.ReadFile(filepath.Join(dir, "worker-started"))
	if err != nil {
		t.Fatal("deadline test did not reach the running file worker")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || !processTerminated(pid) {
		t.Fatal("file worker remained alive after its deadline")
	}
}

func TestFileWorkerOutputBoundAndMaximumRead(t *testing.T) {
	dir := t.TempDir()
	executor := fileTestExecutor(t, dir)
	path := filepath.Join(dir, "sample")
	data := bytes.Repeat([]byte("test"), maxFileChunk/4)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]any{"path": path, "__gadget_test_file_worker": "oversize"})
	if executor.Run(context.Background(), "file.read", params, 0)["ok"] != false {
		t.Fatal("oversize valid worker stdout was accepted")
	}
	// Redundant components approach the accepted path length without requiring
	// an actual filesystem entry with a 4096-byte name.
	longPath := dir + strings.Repeat(string(filepath.Separator)+".", (4096-len(dir)-len("/sample"))/2) + string(filepath.Separator) + "sample"
	body := payload(t, runFile(t, executor, "file.read", map[string]any{"path": longPath, "limit": maxFileChunk}))
	decoded, err := base64.StdEncoding.DecodeString(body["data_b64"].(string))
	if err != nil || !bytes.Equal(decoded, data) || body["eof"] != true {
		t.Fatal("maximum file read did not preserve its complete 64 KiB chunk")
	}
	message, err := encodeMessage(map[string]any{"method": "link.result", "id": strings.Repeat("a", 100), "ok": true, "payload": body})
	if err != nil || len(message) > maxFileWorkerOutput {
		t.Fatal("maximum file read response exceeds the worker or control message output limit")
	}
}
