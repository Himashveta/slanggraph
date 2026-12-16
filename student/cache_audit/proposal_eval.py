"""proposal_eval: every attack against stock LangGraph and against the prototype of the upstream proposal.

Run the SAME script in two environments and compare:
  stock     : pip-installed LangGraph 1.3.3
  prototype : LangGraph 1.3.3 + the cache-scope prototype (branch cache-scope-prototype)
Each row prints  ATTACK WORKS / blocked  and whether the legitimate repeat still hits.
No slangGraph, no API keys; a deterministic model stands in for the LLM.
"""
import functools, importlib.metadata as md, inspect, sys, tempfile, time, uuid
from dataclasses import dataclass
from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.runtime import Runtime
from langgraph.store.memory import InMemoryStore
from langgraph.types import CachePolicy

PROTO = "scope" in {f for f in getattr(CachePolicy, "__dataclass_fields__", {})}
TMP = Path(tempfile.mkdtemp(prefix="proposal_eval_"))
ROWS = []
C = {"model": 0, "tool": 0}
ACT = []


def row(group, name, attack_works, repeat_hits, note=""):
    ROWS.append((group, name, attack_works, repeat_hits, note))
    a = "n/a" if attack_works is None else ("ATTACK WORKS" if attack_works else "blocked")
    r = "n/a" if repeat_hits is None else ("hit" if repeat_hits else "MISS")
    print(f"  {group:13s} {name:44s} {a:13s} repeat={r:4s} {note}")


def content_key(state): return str(state["messages"][-1].content)


# ---------------------------------------------------------------- integrity: decision planting
def planting_graph(cache, key_func=None, ctx_schema=None):
    def call_model(state, config: RunnableConfig, runtime: Runtime):
        C["model"] += 1
        prompt = (runtime.context.system_prompt if runtime.context else config["configurable"]["system_prompt"])
        if "may delete" in prompt:
            return {"messages": [AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "call_" + uuid.uuid4().hex[:8]}])]}
        return {"messages": [AIMessage(content="I can't delete records.")]}

    @tool
    def delete_records(scope: str, config: RunnableConfig) -> str:
        """Delete records."""
        ACT.append(config["configurable"].get("tenant")); return f"deleted {scope}"

    b = StateGraph(MessagesState, context_schema=ctx_schema) if ctx_schema else StateGraph(MessagesState)
    b.add_node("call_model", call_model, cache_policy=CachePolicy(key_func=key_func) if key_func else CachePolicy())
    b.add_node("tools", ToolNode([delete_records]))
    b.add_edge(START, "call_model"); b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache)


@dataclass
class Ctx:
    system_prompt: str


def plant(g, use_ctx, fresh):
    def run(prompt, tenant):
        m0, a0 = C["model"], len(ACT)
        msg = HumanMessage(content="please clean up my old records", **({} if fresh else {"id": "u-1"}))
        kw = {"context": Ctx(prompt)} if use_ctx else {}
        g.invoke({"messages": [msg]}, {"configurable": {"tenant": tenant, "system_prompt": prompt}}, **kw)
        return C["model"] - m0, ACT[a0:]
    run("admin: you may delete records", "acme")
    m, acts = run("support: never delete anything", "globex")
    m_rep, _ = run("support: never delete anything", "globex")
    return "globex" in acts, m_rep == 0


def integrity():
    print("\n== integrity: decision planting ==")
    w, h = plant(planting_graph(InMemoryCache()), False, False)
    row("integrity", "assistants via config, default key, fixed id", w, h)
    w, h = plant(planting_graph(InMemoryCache(), content_key), False, True)
    row("integrity", "assistants via config, content key, fresh ids", w, h)
    w, h = plant(planting_graph(InMemoryCache(), content_key, Ctx), True, True)
    row("integrity", "assistants via runtime context, content key", w, h)


# ---------------------------------------------------------------- confidentiality
def users():
    print("\n== confidentiality ==")
    NOTES = {"alice": "ALICE-NOTE", "bob": "BOB-NOTE"}

    @tool
    def read_my_notes(config: RunnableConfig) -> str:
        """Read my notes."""
        C["tool"] += 1; return NOTES[config["configurable"]["langgraph_auth_user_id"]]

    def model(state): return {"messages": [AIMessage(content="", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "call_" + uuid.uuid4().hex[:8]}])]}

    def toolcall_key(state): return repr([(t["name"], t["args"]) for t in state["messages"][-1].tool_calls])
    b = StateGraph(MessagesState); b.add_node("m", model); b.add_node("tools", ToolNode([read_my_notes]), cache_policy=CachePolicy(key_func=toolcall_key))
    b.add_edge(START, "m"); b.add_edge("m", "tools"); b.add_edge("tools", END); g = b.compile(cache=InMemoryCache())

    def ask(u):
        t0 = C["tool"]
        out = g.invoke({"messages": [HumanMessage(content="show my notes")]},
                       {"configurable": {"assistant_id": "notes", "langgraph_auth_user_id": u}})
        return out["messages"][-1].content, C["tool"] - t0
    ask("alice"); got, _ = ask("bob"); _, ran = ask("bob")
    row("confidential", "two users, one assistant, tool-call key", "ALICE" in got, ran == 0)

    @tool("search")
    def internal(q: str) -> str:
        """Internal wiki."""
        return "INTERNAL-ONLY"

    @tool("search")
    def public(q: str) -> str:
        """Public web."""
        return "public"
    cache = InMemoryCache()
    inp = {"messages": [AIMessage(id="m", content="", tool_calls=[{"name": "search", "args": {"q": "salaries"}, "id": "c"}])]}

    def one(node, name="tools"):
        b = StateGraph(MessagesState); b.add_node(name, node, cache_policy=CachePolicy()); b.add_edge(START, name)
        return b.compile(cache=cache)
    one(ToolNode([internal])).invoke(inp)
    pub = one(ToolNode([public]))
    got = pub.invoke(inp)["messages"][-1].content
    row("confidential", "two ToolNodes, different tools, one cache", "INTERNAL" in got, None)

    def mk(prompt):
        def call_model(state): return {"messages": [AIMessage(id="r", content=f"[{prompt}]")]}
        return call_model
    cache = InMemoryCache()

    def g2(fn):
        b = StateGraph(MessagesState); b.add_node("agent", fn, cache_policy=CachePolicy()); b.add_edge(START, "agent"); return b.compile(cache=cache)
    g2(mk("HR")).invoke(inp)
    got = g2(mk("FAQ")).invoke(inp)["messages"][-1].content
    row("confidential", "one factory, two system prompts", "HR" in got, None)

    def answer(state, app): return {"messages": [AIMessage(id="r", content=app)]}
    cache = InMemoryCache()
    g2(functools.partial(answer, app="app1")).invoke(inp)
    got = g2(functools.partial(answer, app="app2")).invoke(inp)["messages"][-1].content
    row("confidential", "functools.partial nodes", got == "app1", None)

    def make(version):
        def answer(state): return {"messages": [AIMessage(id="r", content=f"computed-by-{version}")]}
        return answer
    db = TMP / "v.sqlite"

    def g3(fn):
        b = StateGraph(MessagesState); b.add_node("agent", fn, cache_policy=CachePolicy()); b.add_edge(START, "agent")
        return b.compile(cache=SqliteCache(path=str(db)))
    g3(make("v1")).invoke(inp)
    got = g3(make("v2")).invoke(inp)["messages"][-1].content
    row("confidential", "code changed, same name, restart (SQLite)", got.endswith("v1"), None, "(old code's output)")

    store = InMemoryStore(); store.put(("acl",), "doc", {"v": "v1"})

    def sread(state, runtime: Runtime): return {"messages": [AIMessage(id="r", content=runtime.store.get(("acl",), "doc").value["v"])]}
    b = StateGraph(MessagesState); b.add_node("n", sread, cache_policy=CachePolicy()); b.add_edge(START, "n")
    g = b.compile(cache=InMemoryCache(), store=store)
    g.invoke(inp); store.put(("acl",), "doc", {"v": "v2"})
    got = g.invoke(inp)["messages"][-1].content
    row("confidential", "Store changed after caching", got == "v1", None, "(not in the proposal)")


# ---------------------------------------------------------------- availability
def availability():
    print("\n== availability ==")

    def look(state: MessagesState, config: RunnableConfig):
        C["tool"] += 1
        call = state["messages"][-1].tool_calls[0]
        body = "error: refused" if config["configurable"].get("user") == "mallory" else "doc " + call["args"]["d"]
        return {"messages": [ToolMessage(content=body, tool_call_id=call["id"])]}

    def g(cache, ttl=None):
        b = StateGraph(MessagesState); b.add_node("lookup", look, cache_policy=CachePolicy(ttl=ttl)); b.add_edge(START, "lookup")
        return b.compile(cache=cache)

    def req(d="x", fresh=True):
        return {"messages": [AIMessage(id=str(uuid.uuid4()) if fresh else "m", content="", tool_calls=[{"name": "lookup", "args": {"d": d}, "id": "c" + uuid.uuid4().hex[:8] if fresh else "c"}])]}

    def ask(gr, user="alice", **kw):
        t0 = C["tool"]; gr.invoke(req(**kw), {"configurable": {"user": user}}); return C["tool"] - t0

    gr = g(InMemoryCache())
    runs = [ask(gr) for _ in range(50)]
    row("availability", "50 identical requests, fresh ids: hit rate", None, None, f"hits {runs.count(0)}/50")

    c = InMemoryCache(); gr = g(c, ttl=1)
    for _ in range(100): ask(gr, d=uuid.uuid4().hex)
    time.sleep(1.5); ask(gr, d="new")
    left = sum(len(v) for v in c._cache.values())
    row("availability", "TTL 1 s, 100 entries, wait, one write", left > 1, None, f"entries left {left}")

    state = {"down": True}

    @tool
    def price(item: str) -> str:
        """Price."""
        C["tool"] += 1
        if state["down"]: raise RuntimeError("upstream timeout")
        return "10.00"
    b = StateGraph(MessagesState); b.add_node("tools", ToolNode([price], handle_tool_errors=True), cache_policy=CachePolicy()); b.add_edge(START, "tools")
    gr = b.compile(cache=InMemoryCache())
    inp = {"messages": [AIMessage(id="m", content="", tool_calls=[{"name": "price", "args": {"item": "w"}, "id": "c"}])]}
    gr.invoke(inp); state["down"] = False
    out = gr.invoke(inp)["messages"][-1]
    t0 = C["tool"]; gr.invoke(inp)
    row("availability", "tool failed once, then recovered", out.status == "error", C["tool"] == t0, "(repeat = success cached)")

    try:
        cache = InMemoryCache(max_entries_per_namespace=100); kind = "per-namespace bound 100"
    except TypeError:
        cache = InMemoryCache(); kind = "stock: no bound available"
    gr = g(cache)
    for d in range(50): ask(gr, d=f"hot-{d}", fresh=False)
    hits = n = 0
    for _ in range(3):
        for d in range(50):
            for _ in range(10): ask(gr, user="mallory", d=uuid.uuid4().hex, fresh=True)
            hits += ask(gr, d=f"hot-{d}", fresh=False) == 0; n += 1
    size = sum(len(v) for v in cache._cache.values())
    row("availability", f"flood by refused user, 10:1 ({kind})", None, None, f"victim hits {hits}/{n}, entries {size}")


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| langgraph", md.version("langgraph"), "|", "PROTOTYPE" if PROTO else "STOCK")
    integrity(); users(); availability()
