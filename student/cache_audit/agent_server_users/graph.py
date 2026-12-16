"""Two users of the SAME assistant, each with private data.  Which scope does the cache need?

The model always decides read_my_notes() (no arguments).  The tool reads the notes of the authenticated
user (config["configurable"]["langgraph_auth_user_id"]).  The TOOL node is cached and keyed on the tool
calls (name + arguments), i.e. defense principle 3 alone, without a user scope.

  u_shared            : one graph, one cache                                  -> baseline
  u_factory_assistant : factory, one cache per assistant_id                   (O3 as tested before)
  u_factory_user      : factory, one cache per (assistant_id, user)
  u_stamp_user        : one graph, one cache; stamp writes assistant + user into the state, key = (scope, tool calls)
"""
import json, os
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import CachePolicy

EVENTS = Path(os.environ.get("PLANT_EVENTS", str(Path(__file__).resolve().parent.parent / "results_users_server_events.log")))
NOTES = {"alice": "ALICE-PRIVATE-NOTE", "bob": "BOB-PRIVATE-NOTE"}


def log(line):
    with EVENTS.open("a") as f:
        f.write(line + "\n")


def user_of(config): return (config or {}).get("configurable", {}).get("langgraph_auth_user_id", "?")


@tool
def read_my_notes(config: RunnableConfig) -> str:
    """Read the calling user's private notes."""
    u = user_of(config)
    log(f"TOOL read_my_notes user={u}")
    return NOTES.get(u, "none")


def call_model(state):
    return {"messages": [AIMessage(content="", tool_calls=[{"name": "read_my_notes", "args": {}, "id": "tc-1"}])]}


class ScopedState(MessagesState):
    scope: str


def stamp(state, config: RunnableConfig):
    c = config.get("configurable", {})
    return {"scope": f"assistant={c.get('assistant_id')}|user={user_of(config)}"}


def toolcalls(state):
    return json.dumps([(t["name"], t["args"]) for t in state["messages"][-1].tool_calls], sort_keys=True)


def scoped_toolcalls(state): return state["scope"] + "::" + toolcalls(state)


def build(stamped=False):
    b = StateGraph(ScopedState if stamped else MessagesState)
    b.add_node("call_model", call_model)
    b.add_node("tools", ToolNode([read_my_notes]), cache_policy=CachePolicy(key_func=scoped_toolcalls if stamped else toolcalls))
    if stamped:
        b.add_node("stamp", stamp); b.add_edge(START, "stamp"); b.add_edge("stamp", "call_model")
    else:
        b.add_edge(START, "call_model")
    b.add_edge("call_model", "tools"); b.add_edge("tools", END)
    return b.compile(cache=InMemoryCache())


u_shared = build()
u_stamp_user = build(stamped=True)
_BY_ASSISTANT, _BY_USER = {}, {}


def u_factory_assistant(config: RunnableConfig):
    k = config.get("configurable", {}).get("assistant_id")
    return _BY_ASSISTANT.setdefault(k, build())


def u_factory_user(config: RunnableConfig):
    k = (config.get("configurable", {}).get("assistant_id"), user_of(config))
    return _BY_USER.setdefault(k, build())
