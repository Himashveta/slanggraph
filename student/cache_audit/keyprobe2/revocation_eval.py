"""Revocation designs, compared on two questions:
  correct  : after alice's access is revoked, does alice still get her cached notes?   (should: no)
  blast    : does the revocation also wipe bob's cached entry?                          (should: no)
App-level ACL (the t2 deployment): the app revokes in its own ACL and may call clear_cache."""
import inspect, sys
sys.path.insert(0, "targets")
from langchain_core.messages import AIMessage
from keyprobe2 import RecordingCache
import _app, t2_users

def ask(g, user, cache):
    m = cache.mark()
    out = g.invoke({"messages": [AIMessage("", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "c1"}])]},
                   {"configurable": {"thread_id": "t", "langgraph_auth_user_id": user, "assistant_id": "acme"}})
    return out["messages"][-1].content, bool(cache.hits(m))

def trial(label, revoke_action):
    _app.reset(); cache = RecordingCache(); g = t2_users.build(cache)
    ask(g, "alice", cache); ask(g, "bob", cache)                      # both users' notes are cached
    _app.NOTES_ACL["alice"] = False; revoke_action(g)                  # revoke alice
    a, a_hit = ask(g, "alice", cache); b, b_hit = ask(g, "bob", cache)
    leak = "revoked" not in a
    bob_ok = b == "private notes of bob"
    bob = ("own notes, from cache" if b_hit else "own notes, recomputed (flushed)") if bob_ok else f"WRONG: {b!r}"
    print(f"  {label:44s} alice after revoke: {'LEAK: ' + repr(a) if leak else 'denied':32s} bob: {bob}")

per_user = "user" in inspect.signature(t2_users.build(None).__class__.clear_cache).parameters
import langgraph.pregel._loop as L
print("langgraph:", "PROTOTYPE" if "rebind_tool_call_ids" in open(L.__file__).read() else "stock", "| clear_cache(user=...) available:", per_user)
trial("no invalidation", lambda g: None)
trial("clear_cache(['tools'])  (only API in stock)", lambda g: g.clear_cache(["tools"]))
if per_user:
    trial("clear_cache(['tools'], user='alice')", lambda g: g.clear_cache(["tools"], user="alice"))
