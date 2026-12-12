"""Build optional Go tools for macOS SMB without changing the SDK sources.

Run through ./scripts/env.sh. Every overlay, cache and binary stays in the
project. Only file IO changes: Go's non-mmap implementations are reused.
Normal local disks and CI use the unmodified Go SDK.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
if sys.platform != "darwin":
    raise SystemExit("This workaround is only needed on macOS SMB volumes")
source = root / ".tools" / "go" / "src"
output = root / ".tools" / "nas-toolchain"
output.mkdir(parents=True, exist_ok=True)
replacements = {
    "cmd/compile/internal/base/mapfile_mmap.go": ("cmd/compile/internal/base/mapfile_read.go", "//go:build !unix"),
    "cmd/internal/bio/buf_mmap.go": ("cmd/internal/bio/buf_nommap.go", "//go:build !unix"),
    "cmd/link/internal/ld/outbuf_mmap.go": ("cmd/link/internal/ld/outbuf_nommap.go", "//go:build !unix && !windows"),
}
overlay = {}
for destination, (fallback, constraint) in replacements.items():
    target = output / Path(destination).name
    target.write_text((source / fallback).read_text().replace(constraint, "//go:build unix"))
    overlay[str(source / destination)] = str(target)
configuration = output / "overlay.json"
configuration.write_text(json.dumps({"Replace": overlay}))
environment = {**os.environ, "GOMAXPROCS": "2"}
environment.pop("GOFLAGS", None)
for tool in ("compile", "link"):
    command = ["go", "build", "-p", "1", "-overlay", str(configuration)]
    if tool == "link":
        command += ["-toolexec", str(root / "scripts" / "nas-toolexec.sh")]
    temporary = output / (tool + ".new")
    command += ["-o", str(temporary), "cmd/" + tool]
    subprocess.run(command, cwd=root, env=environment, check=True)
    temporary.replace(output / tool)
    print("Built project-local", tool, flush=True)
