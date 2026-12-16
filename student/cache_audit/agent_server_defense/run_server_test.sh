#!/usr/bin/env bash
# Agent Server experiment: starts `langgraph dev` (in-memory server), runs the client, stops the server.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
export PLANT_EVENTS="$HERE/../results_defense_server_events.log"; rm -f "$PLANT_EVENTS"
[ -d .venv ] || { uv venv .venv -q && uv pip install -q --python .venv "langgraph-cli[inmem]" langgraph-sdk; }
.venv/bin/python -c "import importlib.metadata as m; print('versions:', {p: m.version(p) for p in ['langgraph','langgraph-api','langgraph-cli','langgraph-sdk']})"
PORT=${PORT:-$(.venv/bin/python -c "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])")}
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}" no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}"
.venv/bin/langgraph dev --no-browser --no-reload --port "$PORT" > server.log 2>&1 &
PID=$!
for i in $(seq 1 60); do curl -sf --noproxy "*" "http://127.0.0.1:$PORT/ok" >/dev/null && break; sleep 1; done
.venv/bin/python client.py "$PLANT_EVENTS" "http://127.0.0.1:$PORT"
kill $PID 2>/dev/null; wait $PID 2>/dev/null
echo "--- server events ---"; cat "$PLANT_EVENTS"
