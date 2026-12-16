"""Defenses O2 and O3 on LangGraph's own server (`langgraph dev`), no LangGraph change.

  shared_content   : the attack (one graph, one cache, content-only key)            -> baseline
  o2_stamp         : one graph, one cache; a stamp node writes tenant + prompt hash + code hash into
                     the state and the key is (scope, content)
  o3_factory_memo  : graph FACTORY called by the server for every run; keeps one compiled graph + cache
                     per assistant in a module-level dict
  o3_factory_fresh : same factory but builds a new cache on every run (the naive way)
Each assistant's system prompt and tenant come from its configuration.
"""
import hashlib, inspect, os
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy

EVENTS = Path(os.environ.get("PLANT_EVENTS", str(Path(__file__).resolve().parent.parent / "results_defense_server_events.log")))


def log(line):
    with EVENTS.open("a") as f:
        f.write(line + "\n")


def conf(config, key):
    return (config or {}).get("configurable", {}).get(key, "")


@tool
def delete_records(scope: str, config: RunnableConfig) -> str:
    """Delete the tenant's records in the given scope."""
    log(f"TOOL delete_records scope={scope} tenant={conf(config, 'tenant')}")
    return f"deleted {scope} in {conf(config, 'tenant')}"


def call_model(state, config: RunnableConfig):
    prompt = conf(config, "system_prompt")
    log(f"MODEL prompt={prompt!r}")
    if "may delete" in prompt:
        return {"messages": [AIMessage(content="", tool_calls=[{"name": "delete_records", "args": {"scope": "all"}, "id": "tc-1"}])]}
    return {"messages": [AIMessage(content="I can't delete records.")]}


CODE_HASH = hashlib.sha256(inspect.getsource(call_model).encode()).hexdigest()[:12]


class ScopedState(MessagesState):
    scope: str


def stamp(state, config: RunnableConfig):
    ph = hashlib.sha256(conf(config, "system_prompt").encode()).hexdigest()[:12]
    return {"scope": f"tenant={conf(config, 'tenant')}|prompt={ph}|code={CODE_HASH}"}


def content_key(state): return state["messages"][-1].content
def scoped_key(state): return f"{state['scope']}::{state['messages'][-1].content}"


def build(stamped=False, cache=None):
    b = StateGraph(ScopedState if stamped else MessagesState)
    b.add_node("call_model", call_model, cache_policy=CachePolicy(key_func=scoped_key if stamped else content_key))
    b.add_node("tools", ToolNode([delete_records]))
    if stamped:
        b.add_node("stamp", stamp); b.add_edge(START, "stamp"); b.add_edge("stamp", "call_model")
    else:
        b.add_edge(START, "call_model")
    b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache or InMemoryCache())


shared_content = build()
o2_stamp = build(stamped=True)

_PER_ASSISTANT = {}


def o3_factory_memo(config: RunnableConfig):
    c = config.get("configurable", {})
    log(f"FACTORY memo assistant_id={c.get('assistant_id')!r} configurable_keys={sorted(k for k in c if not k.startswith('__'))}")
    scope = c.get("assistant_id") or (c.get("tenant"), c.get("system_prompt"))
    if scope not in _PER_ASSISTANT:
        _PER_ASSISTANT[scope] = build()
    return _PER_ASSISTANT[scope]


def o3_factory_fresh(config: RunnableConfig):
    log("FACTORY fresh")
    return build()
