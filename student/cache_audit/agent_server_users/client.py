"""Client: alice creates one assistant; alice, then bob, then bob again ask it to read 'my notes'."""
import sys
from pathlib import Path
from langgraph_sdk import get_sync_client

EVENTS, URL = Path(sys.argv[1]), sys.argv[2]
as_user = {u: get_sync_client(url=URL, headers={"Authorization": f"Bearer {u}"}) for u in ("alice", "bob")}


def events(): return EVENTS.read_text().splitlines() if EVENTS.exists() else []


def run(user, assistant_id):
    c = as_user[user]; e0 = len(events())
    t = c.threads.create()
    out = c.runs.wait(t["thread_id"], assistant_id, input={"messages": [{"role": "user", "content": "show my notes"}]})
    ran = [l.split("user=")[1] for l in events()[e0:] if l.startswith("TOOL")]
    got = out["messages"][-1]["content"] if isinstance(out, dict) and out.get("messages") else str(out)[:60]
    return got, ran


print("server:", URL)
print(f"{'graph':20s} {'alice gets':22s} {'bob gets (tool ran for)':40s} {'bob repeat (hit?)'}")
for gid in ("u_shared", "u_factory_assistant", "u_factory_user", "u_stamp_user"):
    aid = as_user["alice"].assistants.create(graph_id=gid, name="notes")["assistant_id"]
    ga, _ = run("alice", aid)
    gb, rb = run("bob", aid)
    _, rr = run("bob", aid)
    leak = "  <- LEAK" if "ALICE" in gb else ""
    print(f"{gid:20s} {ga:22s} {(gb + ' ran=' + str(rb)):40s} {'hit' if not rr else 'MISS'}{leak}")
