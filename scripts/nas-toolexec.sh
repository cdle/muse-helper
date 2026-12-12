#!/bin/sh
# 仅用于此项目在 macOS SMB 卷上的工具读写兼容层。
set -eu
TASK_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TASK_TOOL=$1
shift
case "${TASK_TOOL##*/}" in
  compile|link)
    TASK_ALTERNATE="$TASK_ROOT/.tools/nas-toolchain/${TASK_TOOL##*/}"
    if [ -x "$TASK_ALTERNATE" ]; then TASK_TOOL=$TASK_ALTERNATE; fi
    ;;
esac
exec "$TASK_TOOL" "$@"
