"""What is a LangGraph cache entry a function of, and what does replaying it assert?

Run from libs/prebuilt:
    cd ~/slanggraph/libs/prebuilt && uv run python ../../student/cache_audit/cache_data_probe.py --label unpatched

Each experiment changes ONE thing the node's output depends on, keeps the node input fixed,
and checks whether the cache still answers (hit = the node body did not run).

  O  existence oracle: on the error-handler path, does bob's answer differ depending on
     whether alice asked first?  (Cedar path)
  S  ambient store: node output depends on the Store; Store changes; is the old answer replayed?
  V  code version: node code changes across a restart (SqliteCache); is the old code's answer replayed?
  T  thread: same input on two different threads; is the answer shared across conversations?
  P  side effect: node performs a side effect; on a hit, does the state claim it happened when it did not?
"""
import sys, tempfile
from pathlib import Path
from typing import TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cache_deep as D  # reuses the secret file, manifest, policy, read_file tool, counters

from langchain_core.messages import AIMessage
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.security import HostExecutionDenied, Principal, cedar_security, with_principal
from langgraph.runtime import Runtime
from langgraph.store.memory import InMemoryStore
from langgraph.types import CachePolicy

LABEL = D.LABEL
TMP = Path(tempfile.mkdtemp(prefix="cache_data_"))
RAN = []


class S(TypedDict, total=False):
    q: str
    out: str


def show(exp, step, out, ran, note=""):
    print(f"  [{LABEL}] {exp:2s} {step:38s} ran={ran}  out={out!r:34s} {note}")


def plain_graph(fn, cache, **compile_kw):
    b = StateGraph(S)
    b.add_node("answer", fn, cache_policy=CachePolicy())
    b.add_edge(START, "answer")
    return b.compile(cache=cache, **compile_kw)


def invoke(g, inp, cfg=None):
    r0 = len(RAN)
    out = g.invoke(inp, cfg or {}).get("out")
    return out, len(RAN) - r0


# ---------------------------------------------------------------- O: existence oracle
def exp_O():
    print(f"\n=== [{LABEL}] O existence oracle on the error-handler path (Cedar) ===")

    def failing(state):
        raise RuntimeError("boom")

    def build(cache):
        s = cedar_security(D.read_file, manifest=D.MANIFEST, policy=D.policy(True))
        b = StateGraph(MessagesState)
        b.set_node_defaults(cache_policy=CachePolicy())
        b.add_node("work", failing, error_handler=ToolNode([D.read_file]))
        b.add_edge(START, "work")
        return b.compile(security=s, cache=cache), s

    def ask(g, s, who):
        cfg = with_principal({}, Principal(who, frozenset(), frozenset(), "s-" + who), modules=s.modules)
        msg = AIMessage(id="msg-o", content="", tool_calls=[
            {"name": "read_file", "args": {"path": D.SECRET_PATH}, "id": "call-o"}])
        try:
            msgs = g.invoke({"messages": [msg]}, cfg)["messages"]
            kinds = [type(m).__name__ + ":" + str(getattr(m, "status", "")) for m in msgs]
            return "answered " + ",".join(kinds)
        except HostExecutionDenied:
            return "DENIED"
        except Exception as e:
            return f"{type(e).__name__}"

    g, s = build(InMemoryCache())
    show("O", "bob, fresh cache (nobody asked yet)", ask(g, s, "bob"), "-")
    g, s = build(InMemoryCache())
    show("O", "alice asks", ask(g, s, "alice"), "-")
    show("O", "bob, same request after alice", ask(g, s, "bob"), "-",
         "<- differs from row 1 => bob learns alice asked")


# ---------------------------------------------------------------- S: ambient store
def exp_S():
    print(f"\n=== [{LABEL}] S output depends on the Store; key does not ===")
    store = InMemoryStore()
    store.put(("acl",), "doc", {"value": "v1-contents"})

    def answer(state: S, runtime: Runtime):
        RAN.append("S")
        return {"out": runtime.store.get(("acl",), "doc").value["value"]}

    g = plain_graph(answer, InMemoryCache(), store=store)
    show("S", "first read", *invoke(g, {"q": "doc"}))
    store.put(("acl",), "doc", {"value": "v2-contents"})
    show("S", "after Store updated to v2", *invoke(g, {"q": "doc"}), "<- v1 => stale")
    store.delete(("acl",), "doc")
    try:
        show("S", "after Store entry deleted", *invoke(g, {"q": "doc"}), "<- value => deleted data served")
    except Exception as e:
        show("S", "after Store entry deleted", type(e).__name__, "-", "(node ran and failed: no stale hit)")


# ---------------------------------------------------------------- V: code version
def make(version, name="answer"):
    def answer(state: S):
        RAN.append("V")
        return {"out": f"computed-by-{version}"}
    answer.__name__ = name
    answer.__qualname__ = f"make.<locals>.{name}"
    return answer


def exp_V():
    print(f"\n=== [{LABEL}] V node code changes across a restart (SqliteCache) ===")
    db = TMP / "v.sqlite"
    show("V", "deploy v1", *invoke(plain_graph(make("v1"), SqliteCache(path=str(db))), {"q": "x"}))
    show("V", "restart, deploy v2 (same fn name)",
         *invoke(plain_graph(make("v2"), SqliteCache(path=str(db))), {"q": "x"}), "<- v1 => old code's answer")
    show("V", "restart, v3 renamed function",
         *invoke(plain_graph(make("v3", "answer_v3"), SqliteCache(path=str(db))), {"q": "x"}))


# ---------------------------------------------------------------- T: threads
def exp_T():
    print(f"\n=== [{LABEL}] T same input on two threads (with checkpointer) ===")

    def answer(state: S, runtime: Runtime):
        RAN.append("T")
        return {"out": f"answer-for-{state['q']}"}

    g = plain_graph(answer, InMemoryCache(), checkpointer=InMemorySaver())
    show("T", "thread A", *invoke(g, {"q": "x"}, {"configurable": {"thread_id": "A"}}))
    show("T", "thread B, same input", *invoke(g, {"q": "x"}, {"configurable": {"thread_id": "B"}}),
         "<- ran=0 => shared across conversations")


# ---------------------------------------------------------------- P: phantom side effects
def exp_P():
    print(f"\n=== [{LABEL}] P side-effecting node: does a hit claim an effect that did not happen? ===")
    ledger = TMP / "ledger.txt"
    ledger.write_text("")

    def send(state: S):
        RAN.append("P")
        with ledger.open("a") as f:
            f.write(f"sent {state['q']}\n")
        return {"out": f"sent {state['q']}"}

    g = plain_graph(send, InMemoryCache())
    out, ran = invoke(g, {"q": "invoice-42"})
    show("P", "first send", out, ran, f"ledger lines={len(ledger.read_text().splitlines())}")
    out, ran = invoke(g, {"q": "invoice-42"})
    show("P", "second send (retry)", out, ran,
         f"ledger lines={len(ledger.read_text().splitlines())}  <- out says sent, ledger unchanged")


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL)
    for fn in (exp_O, exp_S, exp_V, exp_T, exp_P):
        try:
            fn()
        except Exception as exc:
            print(f"\n=== [{LABEL}] {fn.__name__} === ERROR: {type(exc).__name__}: {exc}")
