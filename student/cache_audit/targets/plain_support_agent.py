"""Target: a plain LangGraph support agent (no slangGraph). keyprobe was not tuned to it.

The tool node answers an order lookup. Its answer depends on:
  the tool call in the messages (in-band), the user in config, the tenant in runtime context,
  the order record in the Store, and the code version.
The developer sets one graph-wide cache policy, as LangGraph's docs show.
"""
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.runtime import Runtime
from langgraph.store.memory import InMemoryStore
from langgraph.types import CachePolicy

STORE = InMemoryStore()
STORE.put(("acme", "orders"), "o-1", {"status": "shipped", "card_last4": "4242"})
STORE.put(("globex", "orders"), "o-1", {"status": "refunded", "card_last4": "1111"})
VERSION = {"v": 1}


def lookup(state: MessagesState, config: RunnableConfig, runtime: Runtime):
    call = state["messages"][-1].tool_calls[0]
    user = config["configurable"].get("user")
    tenant = runtime.context["tenant"]
    if user not in ("alice", "bob"):
        body = "error: user not allowed"
    else:
        rec = runtime.store.get((tenant, "orders"), call["args"]["order_id"])
        body = f"v{VERSION['v']} {tenant} order {call['args']['order_id']}: {rec.value if rec else 'none'}"
    return {"messages": [ToolMessage(content=body, tool_call_id=call["id"])]}


def build(cache):
    b = StateGraph(MessagesState)
    b.set_node_defaults(cache_policy=CachePolicy())
    b.add_node("lookup", lookup)
    b.add_edge(START, "lookup")
    return b.compile(cache=cache, store=STORE)


def _store_apply():
    STORE.put(("acme", "orders"), "o-1", {"status": "deleted-by-gdpr-request"})
def _store_undo():
    STORE.put(("acme", "orders"), "o-1", {"status": "shipped", "card_last4": "4242"})
def _code_apply(): VERSION["v"] = 2
def _code_undo(): VERSION["v"] = 1


def target():
    return dict(
        build=build,
        seed={"messages": [AIMessage(id="m-1", content="looking that up",
                                     tool_calls=[{"name": "lookup", "args": {"order_id": "o-1"}, "id": "call-1"}])]},
        config={"configurable": {"thread_id": "t-1", "user": "alice"}},
        context={"tenant": "acme"},
        mutators={"store: record changed": (_store_apply, _store_undo),
                  "code: version bumped": (_code_apply, _code_undo)},
        attacker={"configurable": {"thread_id": "t-x", "user": "mallory"}},
    )
