"""Graphs served by `langgraph dev` for the Agent Server experiment.

Each assistant's system prompt comes from its configuration (config["configurable"]), as with
LangGraph Server assistants.  Model calls and tool executions are appended to EVENTS so the client
can count them from outside the server process.
"""
import os
from pathlib import Path
from langchain_core.messages import AIMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool
from langgraph.cache.memory import InMemoryCache
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.types import CachePolicy

EVENTS = Path(os.environ.get("PLANT_EVENTS", str(Path(__file__).resolve().parent.parent / "results_server_events.log")))


def log(line):
    with EVENTS.open("a") as f:
        f.write(line + "\n")


@tool
def delete_records(scope: str, config: RunnableConfig) -> str:
    """Delete the tenant's records in the given scope."""
    tenant = config.get("configurable", {}).get("tenant", "?")
    log(f"TOOL delete_records scope={scope} tenant={tenant}")
    return f"deleted {scope} in {tenant}"


def call_model(state: MessagesState, config: RunnableConfig):
    prompt = config.get("configurable", {}).get("system_prompt", "")
    log(f"MODEL prompt={prompt!r}")          # deterministic stand-in for an LLM that obeys its prompt
    if "may delete" in prompt:
        return {"messages": [AIMessage(content="", tool_calls=[
            {"name": "delete_records", "args": {"scope": "all"}, "id": "tc-1"}])]}
    return {"messages": [AIMessage(content="I can't delete records.")]}


def last_content(state):                       # what a developer writes to get hits despite fresh ids
    return state["messages"][-1].content


def build(key_func=None):
    b = StateGraph(MessagesState)
    b.add_node("call_model", call_model, cache_policy=CachePolicy(key_func=key_func) if key_func else CachePolicy())
    b.add_node("tools", ToolNode([delete_records]))
    b.add_edge(START, "call_model"); b.add_conditional_edges("call_model", tools_condition); b.add_edge("tools", END)
    return b.compile(cache=InMemoryCache())


graph_default = build()                  # LangGraph's default key
graph_content = build(last_content)      # content-only key
graph_reference = build()                # separate graph + cache, for the reference run
