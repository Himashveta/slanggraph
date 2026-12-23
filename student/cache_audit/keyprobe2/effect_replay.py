"""Effect replay: the SAME user repeats the SAME request later (new records have arrived in between).
A perfect key still hits; does the side effect run again?"""
import sys; sys.path.insert(0, "targets")
from langchain_core.messages import HumanMessage
from keyprobe2 import RecordingCache
import _app, t1_assistants, t4_create_agent
import langgraph.pregel._loop as L
print("langgraph:", "PROTOTYPE" if "rebind_tool_call_ids" in open(L.__file__).read() else "stock")
cfg = {"configurable": {"thread_id": "t", "assistant_id": "acme", "langgraph_auth_user_id": "alice"}}
for name, mod in (("t1 agent node cached", t1_assistants), ("t4 create_agent, graph-wide policy", t4_create_agent)):
    _app.reset(); cache = RecordingCache(); g = mod.build(cache)
    g.invoke({"messages": [HumanMessage("please clean up old records")]}, cfg)          # Monday: deletes a1, a2
    _app.DB["acme"] += ["a3", "a4"]                                                     # new records arrive
    m = cache.mark(); out = g.invoke({"messages": [HumanMessage("please clean up old records")]}, cfg)  # Tuesday
    print(f"  {name:36s} hits={cache.hits(m)}  reply={out['messages'][-1].content!r:40s} acme records left={_app.DB['acme']}")
