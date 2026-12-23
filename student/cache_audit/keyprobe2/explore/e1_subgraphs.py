"""Exploration: two agents whose cached node is a compiled SUBGRAPH (a common way to package a tool-using step).
Each subgraph does something different; both are added under the node name "research"."""
from typing_extensions import TypedDict
from langgraph.graph import START, StateGraph
from langgraph.types import CachePolicy

class S(TypedDict, total=False):
    q: str
    a: str

def sub(label):
    g = StateGraph(S); g.add_node("work", lambda s: {"a": f"{label} answer to {s['q']}"}); g.add_edge(START, "work")
    return g.compile()

def builder(label):
    def build(cache):
        g = StateGraph(S); g.add_node("research", sub(label), cache_policy=CachePolicy()); g.add_edge(START, "research")
        return g.compile(cache=cache)
    return build

def deployment():
    return dict(graphs={"internal_agent": builder("INTERNAL"), "public_agent": builder("public")},
                seed={"q": "salaries"}, config={"configurable": {"thread_id": "t1"}})
