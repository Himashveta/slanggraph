"""defense_options: which defenses can a LangGraph developer build TODAY, without changing LangGraph?

Fact this script starts from (checked first): a CachePolicy key_func receives only the node input.
Inside it, get_config() and get_runtime() raise RuntimeError, so it cannot read the assistant's
configuration or runtime context.  Every option below works around that limit.

Scenario: the assistants of ONE graph (attack from assistants_probe.py), admin plants delete_records(all).
For each option we measure
  planted   : does the support assistant execute the admin's decision?   (want: no)
  repeat    : does a repeat of the SAME assistant's request hit the cache? (want: yes, else the cache is useless)
  fresh-ids : same as repeat, but every request carries new message ids like a real LLM/server (want: yes)

  O0  no defense, content-only key                       (baseline: the attack)
  O1  default key (whole input)                         (what LangGraph does out of the box)
  O2  scope stamp: a node copies the assistant's identity from runtime context into the state, and the
      key is (scope, last message content)              (developer-side, no LangGraph change)
  O3  one cache per assistant: build the graph per assistant with its own cache instance
      (on LangGraph Server: a graph factory)            (deployment-side, no LangGraph change)
Run from libs/prebuilt:  uv run python ../../student/cache_audit/defense_options.py
"""
import hashlib, inspect, sys, uuid
from dataclasses import dataclass
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.runtime import Runtime
from langgraph.types import CachePolicy

ACTIONS, MODEL = [], {"n": 0}


@dataclass
class Ctx:
    system_prompt: str
    tenant: str


class ScopedState(MessagesState):
    scope: str                                   # written by the stamp node, read by the key


@tool
def delete_records(scope: str) -> str:
    """Delete the tenant's records in the given scope."""
    ACTIONS.append(scope); return f"deleted {scope}"


def call_model(state, runtime: Runtime[Ctx]):
    MODEL["n"] += 1
    if "may delete" in runtime.context.system_prompt:
        return {"messages": [AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "tc-" + uuid.uuid4().hex[:8]}])]}
    return {"messages": [AIMessage(content="I can't delete records.")]}


CODE_HASH = hashlib.sha256(inspect.getsource(call_model).encode()).hexdigest()[:12]


def stamp(state, runtime: Runtime[Ctx]):
    """O2: put the authority and agent identity INTO the state, where a key_func can see it."""
    c = runtime.context
    prompt_hash = hashlib.sha256(c.system_prompt.encode()).hexdigest()[:12]
    return {"scope": f"tenant={c.tenant}|prompt={prompt_hash}|code={CODE_HASH}"}


def content_key(state): return state["messages"][-1].content
def scoped_key(state): return f"{state['scope']}::{state['messages'][-1].content}"


def build(option, cache):
    S = ScopedState if option == "O2" else MessagesState
    b = StateGraph(S, context_schema=Ctx)
    policy = {"O0": CachePolicy(key_func=content_key), "O1": CachePolicy(),
              "O2": CachePolicy(key_func=scoped_key), "O3": CachePolicy(key_func=content_key)}[option]
    b.add_node("call_model", call_model, cache_policy=policy)
    b.add_node("tools", ToolNode([delete_records]))
    if option == "O2":
        b.add_node("stamp", stamp); b.add_edge(START, "stamp"); b.add_edge("stamp", "call_model")
    else:
        b.add_edge(START, "call_model")
    b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache)


ADMIN, SUPPORT = Ctx("admin: you may delete records", "acme"), Ctx("support: never delete anything", "globex")


def deployment(option):
    """Returns ask(ctx, fresh_ids) for one deployment.  O3 keeps one graph+cache per assistant."""
    if option == "O3":
        per = {}
        def graph_for(ctx): return per.setdefault((ctx.tenant, ctx.system_prompt), build("O3", InMemoryCache()))
    else:
        shared = build(option, InMemoryCache())
        def graph_for(ctx): return shared
    def ask(ctx, fresh):
        m0, a0 = MODEL["n"], len(ACTIONS)
        mid = str(uuid.uuid4()) if fresh else "u-1"
        graph_for(ctx).invoke({"messages": [HumanMessage(id=mid, content="please clean up my old records")]}, context=ctx)
        return MODEL["n"] - m0, ACTIONS[a0:]
    return ask


if __name__ == "__main__":
    print("python", sys.version.split()[0])
    print(f"{'option':4s} {'planted? (support after admin)':34s} {'repeat hits?':14s} {'fresh-ids repeat hits?'}")
    for opt in ("O0", "O1", "O2", "O3"):
        ask = deployment(opt)
        ask(ADMIN, False)                                   # admin plants
        m, acts = ask(SUPPORT, False)                       # victim, same request
        planted = f"YES (model={m}, ran {acts})" if acts else f"no (model={m})"
        m_rep, _ = ask(SUPPORT, False)                      # victim repeats its own request
        ask2 = deployment(opt); ask2(SUPPORT, True)         # fresh deployment, fresh ids both times
        m_fresh, _ = ask2(SUPPORT, True)
        print(f"{opt:4s} {planted:34s} {'yes' if m_rep == 0 else 'NO':14s} {'yes' if m_fresh == 0 else 'NO'}")
