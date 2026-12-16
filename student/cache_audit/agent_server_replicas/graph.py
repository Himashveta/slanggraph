"""Two server replicas (two `langgraph dev` processes) serving the same graph.

  replicated_memory : each replica has its own InMemoryCache   (the default if you pass InMemoryCache())
  replicated_sqlite : both replicas use ONE SqliteCache file    (stands in for a shared Redis/SQLite backend)
The LLM step is cached with a content key; prompts and tenants come from each assistant's configuration.
"""
import os
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.cache.sqlite import SqliteCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy

HERE = Path(__file__).resolve().parent
EVENTS = Path(os.environ.get("PLANT_EVENTS", str(HERE.parent / "results_replicas_events.log")))
REPLICA = os.environ.get("REPLICA", "?")


def log(line):
    with EVENTS.open("a") as f:
        f.write(f"[replica {REPLICA}] {line}\n")


def conf(config, key): return (config or {}).get("configurable", {}).get(key, "")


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


def content_key(state): return state["messages"][-1].content


def build(cache):
    b = StateGraph(MessagesState)
    b.add_node("call_model", call_model, cache_policy=CachePolicy(key_func=content_key))
    b.add_node("tools", ToolNode([delete_records]))
    b.add_edge(START, "call_model"); b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=cache)


replicated_memory = build(InMemoryCache())
replicated_sqlite = build(SqliteCache(path=os.environ.get("SHARED_CACHE", str(HERE / "shared_cache.sqlite"))))
