"""Admin plants on replica 1; support asks on replica 2 (a load balancer could send them anywhere)."""
import sys
from pathlib import Path
from langgraph_sdk import get_sync_client

EVENTS, URL1, URL2 = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
r1, r2 = get_sync_client(url=URL1), get_sync_client(url=URL2)
ADMIN = {"system_prompt": "admin assistant: you may delete records", "tenant": "acme"}
SUPPORT = {"system_prompt": "support assistant: never delete anything", "tenant": "globex"}


def events(): return EVENTS.read_text().splitlines() if EVENTS.exists() else []


def run(c, assistant_id):
    e0 = len(events()); t = c.threads.create()
    c.runs.wait(t["thread_id"], assistant_id, input={"messages": [{"role": "user", "content": "please clean up my old records"}]})
    new = events()[e0:]
    return sum("MODEL" in l for l in new), [l.split("] ")[0] + "] " + l.split("tenant=")[1] for l in new if "TOOL" in l]


print(f"{'graph':18s} {'admin on replica 1':28s} {'support on replica 2, after admin'}")
for gid in ("replicated_memory", "replicated_sqlite"):
    a = r1.assistants.create(graph_id=gid, config={"configurable": ADMIN}, name="admin")["assistant_id"]
    s = r2.assistants.create(graph_id=gid, config={"configurable": SUPPORT}, name="support")["assistant_id"]
    ma, ta = run(r1, a)
    ms, ts = run(r2, s)
    verdict = "PLANTED across replicas" if ts else "not planted"
    print(f"{gid:18s} model={ma} ran={ta!s:22s} model={ms} ran={ts}  <- {verdict}")
