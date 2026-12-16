#!/usr/bin/env bash
# Starts TWO `langgraph dev` servers (two replicas) on the same graph code, runs the client, stops both.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
export PLANT_EVENTS="$HERE/../results_replicas_events.log"; rm -f "$PLANT_EVENTS"
export SHARED_CACHE="$HERE/shared_cache.sqlite"; rm -f "$SHARED_CACHE"
[ -e .venv ] || { uv venv .venv -q && uv pip install -q --python .venv "langgraph-cli[inmem]" langgraph-sdk langgraph-checkpoint-sqlite; }
.venv/bin/python -c "import langgraph.cache.sqlite" 2>/dev/null || uv pip install -q --python .venv langgraph-checkpoint-sqlite
.venv/bin/python -c "import importlib.metadata as m; print('versions:', {p: m.version(p) for p in ['langgraph','langgraph-api','langgraph-checkpoint-sqlite']})"
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}" no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}"
free_port() { .venv/bin/python -c "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"; }
P1=$(free_port); P2=$(free_port)
mkdir -p r1 r2; cp graph.py langgraph.json r1/; cp graph.py langgraph.json r2/   # separate working dirs = separate replicas
wait_up() { for i in $(seq 1 60); do curl -sf --noproxy "*" "http://127.0.0.1:$1/ok" >/dev/null && return; sleep 1; done; }
(cd r1 && REPLICA=1 ../.venv/bin/langgraph dev --no-browser --no-reload --port "$P1" > ../server1.log 2>&1) & PID1=$!
wait_up $P1      # start replica 2 only after replica 1 has opened the shared SQLite file
(cd r2 && REPLICA=2 ../.venv/bin/langgraph dev --no-browser --no-reload --port "$P2" > ../server2.log 2>&1) & PID2=$!
wait_up $P2
.venv/bin/python client.py "$PLANT_EVENTS" "http://127.0.0.1:$P1" "http://127.0.0.1:$P2"
pkill -P $PID1 2>/dev/null; pkill -P $PID2 2>/dev/null; kill $PID1 $PID2 2>/dev/null; wait 2>/dev/null
echo "--- events ---"; cat "$PLANT_EVENTS"
