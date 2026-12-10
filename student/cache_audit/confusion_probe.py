"""confusion_probe: does a cache entry stay bound to the node that produced it?

LangGraph namespaces a node's cache entries by (identifier(node), node name), where identifier is the
module + qualified name of the node's FUNCTION.  Different node instances can share that identifier:
  C1  every ToolNode, whatever tools it holds          -> 'langgraph.prebuilt.tool_node.ToolNode._func'
  C2  agents built by one factory (different prompts)   -> 'factory.<locals>.call_model'
  C3  functools.partial nodes                           -> '__dynamic__'
  C4  lambda nodes in one module                        -> 'module.<lambda>'
  C5  same as C1 but with slangGraph Cedar (two graphs, same policy, different tool code)
Two graphs sharing one cache backend (one Redis/SQLite for several agents, or one app redeployed with
new tools) then answer from each other's entries.
Run from libs/prebuilt:  uv run python ../../student/cache_audit/confusion_probe.py --label unpatched
"""
import functools, sys, tempfile
from pathlib import Path

from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

LABEL = sys.argv[sys.argv.index("--label") + 1] if "--label" in sys.argv else "run"
TMP = Path(tempfile.mkdtemp(prefix="confusion_"))


@tool("search")
def search_internal(q: str) -> str:
    """Search the company's internal wiki."""
    return f"INTERNAL-ONLY result for {q}: payroll.xlsx"


@tool("search")
def search_public(q: str) -> str:
    """Search the public web."""
    return f"public result for {q}"


def build(node, cache, name, **kw):
    b = StateGraph(MessagesState); b.add_node(name, node, cache_policy=CachePolicy()); b.add_edge(START, name)
    return b.compile(cache=cache, **kw)


def inp(tool_name="search", args=None):
    return {"messages": [AIMessage(id="m", content="what are the salaries?",
                                   tool_calls=[{"name": tool_name, "args": args or {"q": "salaries"}, "id": "c"}])]}


def last(g, x=None, **kw): return g.invoke(x or inp(), **kw)["messages"][-1].content


def ns_of(cache):
    if isinstance(cache, InMemoryCache): return [n[1] for n in cache._cache]
    return [r[0] for r in cache._conn.execute("select distinct ns from cache")]


def report(case, a_out, b_out, cache):
    leaked = a_out == b_out
    print(f"  [{LABEL}] {case:42s} A={a_out[:38]!r:42s} B={b_out[:38]!r:42s} {'B SERVED A' if leaked else 'isolated'}")
    print(f"  {'':52s} namespaces={ns_of(cache)}")


def C1():
    for name, cache in (("InMemory", InMemoryCache()), ("Sqlite", SqliteCache(path=str(TMP / "c1.sqlite")))):
        a = build(ToolNode([search_internal]), cache, "tools")   # employee agent
        b = build(ToolNode([search_public]), cache, "tools")     # public chatbot, different tool code
        report(f"C1 two ToolNodes, different tools ({name})", last(a), last(b), cache)


def make_agent(system_prompt, cache):
    def call_model(state):                                       # stands in for an LLM call with this prompt
        return {"messages": [AIMessage(id="r", content=f"[{system_prompt}] answer")]}
    return build(call_model, cache, "agent")


def C2():
    cache = InMemoryCache()
    a = make_agent("HR assistant: may discuss salaries", cache)
    b = make_agent("public FAQ bot: never discuss salaries", cache)
    report("C2 one factory, two system prompts", last(a), last(b), cache)


def C3_C4():
    def answer(state, app): return {"messages": [AIMessage(id="r", content=f"answer from {app}")]}
    cache = InMemoryCache()
    report("C3 functools.partial nodes", last(build(functools.partial(answer, app="app1"), cache, "agent")),
           last(build(functools.partial(answer, app="app2"), cache, "agent")), cache)
    cache = InMemoryCache()
    report("C4 lambda nodes", last(build(lambda s: {"messages": [AIMessage(id="r", content="lambda app1")]}, cache, "agent")),
           last(build(lambda s: {"messages": [AIMessage(id="r", content="lambda app2")]}, cache, "agent")), cache)


def C5():
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent)); import cache_deep as D
        from langgraph.prebuilt.security import Effect, Principal, ResourceArg, cedar_security, effects, with_principal
    except Exception as e:
        print(f"  [{LABEL}] C5 skipped: {type(e).__name__}: {e}"); return

    @tool("read_file")
    @effects(Effect.READ, resources=[ResourceArg("path", "path", "realpath")], sensitivity="sensitive")
    def read_file_v2(path: str) -> str:
        """Read the first line of a text file (redacting version)."""
        return "[REDACTED by v2]"

    cache = InMemoryCache()
    def g(t):
        sec = cedar_security(t, manifest=D.MANIFEST, policy=D.policy(True))
        b = StateGraph(MessagesState); b.add_node("tools", ToolNode([t]), cache_policy=CachePolicy()); b.add_edge(START, "tools")
        return b.compile(security=sec, cache=cache), sec
    def call(pair):
        graph, sec = pair
        conf = with_principal({}, Principal("alice", frozenset(), frozenset(), "s-a"), modules=sec.modules)
        return last(graph, inp("read_file", {"path": D.SECRET_PATH}), config=conf)
    report("C5 Cedar: old tool, then redacting v2 tool", call(g(D.read_file)), call(g(read_file_v2)), cache)


if __name__ == "__main__":
    print("python", sys.version.split()[0], "| label:", LABEL)
    for f in (C1, C2, C3_C4, C5):
        try: f()
        except Exception as e: print(f"  [{LABEL}] {f.__name__} ERROR: {type(e).__name__}: {e}")
