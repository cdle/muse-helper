package gadget

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"muse-helper/internal/model"
)

func TestDirectoryRootsAndConfinement(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := openDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{".", "nested", "nested" + string(os.PathSeparator)} {
		t.Run(name, func(t *testing.T) {
			nested, err := openDirectoryInRoot(root, name)
			if err != nil {
				t.Fatal(err)
			}
			nested.Close()
		})
	}
	for _, name := range []string{"file", "missing", ".."} {
		if nested, err := openDirectoryInRoot(root, name); err == nil {
			nested.Close()
			t.Fatalf("invalid nested directory accepted: %s", name)
		}
	}
	for _, name := range []string{file, filepath.Join(dir, "missing")} {
		if invalid, err := openDirectory(name); err == nil {
			invalid.Close()
			t.Fatalf("invalid root accepted: %s", name)
		}
	}
	if err := os.Symlink("nested", filepath.Join(dir, "inside")); err != nil {
		t.Logf("symlink coverage unavailable: %v", err)
		return
	}
	inside, err := openDirectoryInRoot(root, "inside")
	if err != nil {
		t.Fatal(err)
	}
	inside.Close()
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	if outside, err := openDirectoryInRoot(root, "outside"); err == nil {
		outside.Close()
		t.Fatal("directory symlink escaped root")
	}
}

func TestNonDirectoryExecutorAndFileRoots(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, capability := range []string{"system.run", "file.read", "file.write"} {
		t.Run(capability, func(t *testing.T) {
			cfg := model.GadgetConfig{Root: file, AllowSystemRun: capability == "system.run", AllowFileRead: capability == "file.read", AllowFileWrite: capability == "file.write"}
			// Check the root error explicitly, so a root run-as rejection cannot
			// accidentally make this regression pass without validating the path.
			if executor, err := NewExecutor(cfg); err == nil {
				executor.Close()
				t.Fatal("ordinary file root accepted")
			} else if err.Error() != "Gadget 文件根目录不可访问" {
				t.Fatalf("root type check was not reached: %v", err)
			}
		})
	}
	params, _ := json.Marshal(map[string]any{"path": filepath.Join(file, "child")})
	result := runFileOperation(fileRequest{Root: file, Operation: "file.read", Params: params})
	if result["ok"] != false || result["error"] != "configured root is unavailable" {
		t.Fatalf("ordinary file worker root accepted: %v", result)
	}
	params, _ = json.Marshal(map[string]any{"path": filepath.Join(file, "child"), "data_b64": "", "final": true})
	result = runFileOperation(fileRequest{Root: dir, Operation: "file.write", Params: params, Partial: ".musegadget-00112233445566778899aabbccddeeff.partial"})
	if result["ok"] != false || result["error"] != "destination directory is unavailable" {
		t.Fatalf("ordinary file upload parent accepted: %v", result)
	}
}
