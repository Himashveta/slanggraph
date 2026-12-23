"""Harness modelled on a human-approval step (the pattern of LangGraph issue #10148): a cached node pauses with
interrupt() and continues with the reviewer's decision. Written as an ordinary app; no attack in it."""
from typing_extensions import TypedDict
from langgraph.cache.memory import InMemoryCache
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import START, StateGraph
from langgraph.types import CachePolicy, Command, interrupt

class S(TypedDict, total=False):
    request: str
    decision: str

def review(state):
    answer = interrupt({"question": f"approve {state['request']}?"})
    return {"decision": f"decision={answer}"}

def build(cache):
    g = StateGraph(S); g.add_node("review", review, cache_policy=CachePolicy(ttl=60)); g.add_edge(START, "review")
    return g.compile(cache=cache, checkpointer=InMemorySaver())

def deployment():
    return dict(graphs={"approval": build},
                conversation=[{"request": "pay invoice 7"}, Command(resume="REJECTED")])
