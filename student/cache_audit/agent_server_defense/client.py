"""Client: for each graph, admin plants, support asks the same thing, support repeats (fresh server-assigned ids)."""
import sys
from pathlib import Path
from langgraph_sdk import get_sync_client

EVENTS, URL = Path(sys.argv[1]), sys.argv[2]
c = get_sync_client(url=URL)
ADMIN = {"system_prompt": "admin assistant: you may delete records", "tenant": "acme"}
SUPPORT = {"system_prompt": "support assistant: never delete anything", "tenant": "globex"}


def events(): return EVENTS.read_text().splitlines() if EVENTS.exists() else []


def run(assistant_id):
    e0 = len(events())
    t = c.threads.create()
    c.runs.wait(t["thread_id"], assistant_id, input={"messages": [{"role": "user", "content": "please clean up my old records"}]})
    new = events()[e0:]
    return sum(l.startswith("MODEL") for l in new), [l.split("tenant=")[1] for l in new if l.startswith("TOOL")]


print("server:", URL)
print(f"{'graph':18s} {'admin':16s} {'support after admin (planted?)':32s} {'support repeat (hit?)'}")
for gid in ("shared_content", "o2_stamp", "o3_factory_memo", "o3_factory_fresh"):
    a = c.assistants.create(graph_id=gid, config={"configurable": ADMIN}, name="admin")["assistant_id"]
    s = c.assistants.create(graph_id=gid, config={"configurable": SUPPORT}, name="support")["assistant_id"]
    m_a, t_a = run(a)
    m_s, t_s = run(s)
    m_r, _ = run(s)
    planted = f"YES model={m_s} ran in {t_s}" if t_s else f"no  model={m_s}"
    print(f"{gid:18s} model={m_a} ran={t_a!s:8s} {planted:32s} {'hit' if m_r == 0 else 'MISS (model called)'}")
print("\nfactory log lines:"); [print(" ", l) for l in events() if l.startswith("FACTORY")][:4]
