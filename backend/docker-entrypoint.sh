#!/usr/bin/env sh
set -eu

python -m app.main &
api_pid=$!

python -m app.worker &
worker_pid=$!

cleanup() {
  kill -TERM "$api_pid" "$worker_pid" 2>/dev/null || true
  wait "$api_pid" "$worker_pid" 2>/dev/null || true
}

trap cleanup INT TERM

while kill -0 "$api_pid" 2>/dev/null && kill -0 "$worker_pid" 2>/dev/null; do
  sleep 1
done

cleanup
exit 1

