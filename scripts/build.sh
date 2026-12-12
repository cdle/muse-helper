#!/bin/sh
# 与 CI 共用的单平台构建与打包命令。
set -eu
PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$PROJECT_ROOT"
VERSION=${VERSION:-dev}
TARGET_OS=${TARGET_OS:-$(go env GOOS)}
TARGET_ARCH=${TARGET_ARCH:-$(go env GOARCH)}
case "$VERSION" in *[!A-Za-z0-9._-]*|'') printf '%s\n' 'VERSION 仅允许字母、数字、点、下划线和连字符' >&2; exit 1;; esac
case "$TARGET_OS/$TARGET_ARCH" in linux/amd64|linux/arm64|darwin/amd64|darwin/arm64|windows/amd64) ;; *) printf '%s\n' '不支持的目标平台' >&2; exit 1;; esac
TASK_NAME="muse-helper_${VERSION}_${TARGET_OS}_${TARGET_ARCH}"
TASK_STAGE="dist/$TASK_NAME"
mkdir -p "$TASK_STAGE"
TASK_EXE=muse-helper
if [ "$TARGET_OS" = windows ]; then TASK_EXE=muse-helper.exe; fi
CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$TARGET_ARCH" go build -p 2 -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$TASK_STAGE/$TASK_EXE" ./cmd/muse-helper
cp README.md REPORT.md THIRD_PARTY_NOTICES.md "$TASK_STAGE/"
mkdir -p "$TASK_STAGE/docs" "$TASK_STAGE/deploy"
cp docs/DEPLOYMENT.md docs/PROTOCOL.md docs/EXTENSIONS.md "$TASK_STAGE/docs/"
cp deploy/muse-helper.service deploy/compose.yml "$TASK_STAGE/deploy/"
python3 scripts/licenses.py "$TASK_STAGE"
python3 scripts/package.py "$TASK_STAGE" "$TARGET_OS"
