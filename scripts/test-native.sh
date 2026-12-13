#!/usr/bin/env bash
# Git Bash on Windows and Bash on macOS share this invocation and exit handling.
set -euo pipefail
mkdir -p logs
set +e
go test -json -count=1 -timeout 120s -p 2 ./... 2>&1 | tee logs/native-test.jsonl
native_pipeline_status=("${PIPESTATUS[@]}")
set -e
native_test_status=${native_pipeline_status[0]}
if ! node scripts/annotate-go-test.cjs logs/native-test.jsonl "$native_test_status"; then
  printf '%s\n' '::error::Unable to summarize native Go tests; see logs/native-test.jsonl.'
  if [ "$native_test_status" -eq 0 ]; then
    native_test_status=1
  fi
fi
if [ "${native_pipeline_status[1]}" -ne 0 ]; then
  printf '%s\n' '::error::Unable to save native Go test output.'
  if [ "$native_test_status" -eq 0 ]; then
    native_test_status=1
  fi
fi
exit "$native_test_status"
