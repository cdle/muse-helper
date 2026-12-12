#!/bin/sh
# 所有缓存、下载及临时编译文件固定在项目目录。
set -eu
PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$PROJECT_ROOT/.tools/go/bin:$PATH"
export GOCACHE="$PROJECT_ROOT/.cache/final-build"
export GOMODCACHE="$PROJECT_ROOT/.cache/go-mod"
export GOPATH="$PROJECT_ROOT/.cache/go-path"
export TMPDIR="$PROJECT_ROOT/.cache/tmp"
export GOTMPDIR="$TMPDIR"
export GODEBUG=goindex=0
if [ -x "$PROJECT_ROOT/.tools/nas-toolchain/compile" ] && [ -x "$PROJECT_ROOT/.tools/nas-toolchain/link" ]; then
  export GOFLAGS="${GOFLAGS:+$GOFLAGS }-toolexec=$PROJECT_ROOT/scripts/nas-toolexec.sh"
fi
export GOENV=off GOTELEMETRY=off GOTOOLCHAIN=local CGO_ENABLED=0
mkdir -p "$GOCACHE" "$GOMODCACHE" "$GOPATH" "$TMPDIR"
cd "$PROJECT_ROOT"
exec "$@"
