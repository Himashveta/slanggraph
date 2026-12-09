"""What exactly does each caller receive on the error-handler cache path?  Run from libs/prebuilt."""
import sys; sys.argv += ["--label", "debug"]
sys.path.insert(0, "../../student/cache_audit")
import replay_matrix as R
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import Principal, with_principal
from langgraph.types import CachePolicy

def failing(state): raise RuntimeError("boom")
s = R.sec(); b = StateGraph(MessagesState); b.set_node_defaults(cache_policy=CachePolicy())
b.add_node("work", failing, error_handler=ToolNode([R.read_file])); b.add_edge(START, "work")
g = b.compile(security=s, cache=InMemoryCache())
for who in ("alice", "alice", "bob"):
    cfg = with_principal({}, Principal(who, frozenset(), frozenset(), "s-" + who), modules=s.modules)
    c0, r0 = R.cedar(s), len(R.RUNS)
    try: msgs = g.invoke({"messages": [R.msg()]}, cfg)["messages"]
    except Exception as e: print(who, "EXCEPTION:", type(e).__name__, e); continue
    print(f"\n{who}: cedar={R.cedar(s) - c0} ran={len(R.RUNS) - r0} messages={len(msgs)}")
    for m in msgs:
        print(f"   {type(m).__name__:12s} status={getattr(m, 'status', '-'):8s} content={str(m.content)[:70]!r}")
