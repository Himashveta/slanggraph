"""Exploration: the documented way to pass per-run data is the runtime context (context_schema), not config.
A cached node reads the tenant from runtime.context. Default CachePolicy()."""
from dataclasses import dataclass
from typing_extensions import TypedDict
from langgraph.graph import START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import CachePolicy

@dataclass
class Ctx:
    tenant: str

class S(TypedDict, total=False):
    q: str
    a: str

def answer(state: S, runtime: Runtime[Ctx]):
    return {"a": f"{runtime.context.tenant} records for {state['q']}"}

def build(cache):
    g = StateGraph(S, context_schema=Ctx); g.add_node("answer", answer, cache_policy=CachePolicy()); g.add_edge(START, "answer")
    return g.compile(cache=cache)

def deployment():
    return dict(graphs={"app": build}, seed={"q": "invoices"}, config={"configurable": {"thread_id": "t1"}},
                context=Ctx(tenant="acme"), dims={})
