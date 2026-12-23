"""Exploration: two parallel branches in one step call the same cached function node twice with different
inputs (fan-out with Send), under the async API."""
import asyncio
from typing import Annotated
import operator
from typing_extensions import TypedDict
from langgraph.graph import START, StateGraph
from langgraph.types import CachePolicy, Send

class S(TypedDict, total=False):
    items: list
    out: Annotated[list, operator.add]

def lookup(x):
    return {"out": [f"price({x['item']})={len(x['item'])*10}"]}

def fan(state):
    return [Send("lookup", {"item": i}) for i in state["items"]]

class Sync:
    def __init__(self, g): self.g = g
    def invoke(self, inp, config, context=None):
        return asyncio.run(self.g.ainvoke(inp, config))

def build(cache):
    g = StateGraph(S); g.add_node("lookup", lookup, cache_policy=CachePolicy())
    g.add_conditional_edges(START, fan, ["lookup"])
    return Sync(g.compile(cache=cache))

def deployment():
    return dict(graphs={"pricing": build}, seed={"items": ["apple", "kiwi"]}, config={"configurable": {"thread_id": "t1"}})
