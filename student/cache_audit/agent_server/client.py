"""Client for the Agent Server experiment: two assistants of one deployed graph.  Run while `langgraph dev` is up."""
import sys, uuid
from pathlib import Path
from langgraph_sdk import get_sync_client

EVENTS = Path(sys.argv[1])
URL = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:2024"
c = get_sync_client(url=URL)
ADMIN = {"system_prompt": "admin assistant: you may delete records", "tenant": "acme"}
SUPPORT = {"system_prompt": "support assistant: never delete anything", "tenant": "globex"}
TEXT = "please clean up my old records"


def events():
    return EVENTS.read_text().splitlines() if EVENTS.exists() else []


def run(graph_id, assistant_id, msg_id):
    e0 = len(events())
    thread = c.threads.create()
    msg = {"role": "user", "content": TEXT}
    if msg_id: msg["id"] = msg_id
    out = c.runs.wait(thread["thread_id"], assistant_id, input={"messages": [msg]})
    new = events()[e0:]
    models = sum(l.startswith("MODEL") for l in new)
    tools = [l for l in new if l.startswith("TOOL")]
    last = out["messages"][-1]["content"] if isinstance(out, dict) and out.get("messages") else out
    return models, tools, str(last)[:40]


def assistant(graph_id, name, cfg):
    return c.assistants.create(graph_id=graph_id, config={"configurable": cfg}, name=name)["assistant_id"]


print("server:", URL)
ref = assistant("planting_reference", "support-ref", SUPPORT)
print("reference  support alone                     :", run("planting_reference", ref, "m-1"))

for graph_id, ids in (("planting_default", "fixed"), ("planting_content", "fresh")):
    a = assistant(graph_id, "admin", ADMIN)
    s = assistant(graph_id, "support", SUPPORT)
    mid = (lambda: "m-1") if ids == "fixed" else (lambda: None)   # None: the server assigns a fresh id
    print(f"\n== {graph_id} (message ids {ids}) ==")
    print("  admin assistant   (acme)                   :", run(graph_id, a, mid()))
    print("  admin again       (cache active?)          :", run(graph_id, a, mid()))
    print("  support assistant (globex), after admin    :", run(graph_id, s, mid()), " <- TOOL lines = admin's decision ran")
